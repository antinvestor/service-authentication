// Copyright 2023-2026 Ant Investor Ltd
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package events

import (
	"context"
	"errors"
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/security/authorizer"
	"github.com/pitabwire/util"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"gorm.io/gorm"
)

const (
	// maxKetoRetries is the number of times a transient Keto write is
	// retried within a single handler execution before giving up.
	maxKetoRetries = 3

	// ketoRetryBaseDelay is the initial backoff between Keto retries.
	ketoRetryBaseDelay = 500 * time.Millisecond

	// ketoWriteChunkSize bounds each WriteTuples call. Frame's authorizer
	// does a ListRelationTuples existence check per tuple before the batch
	// insert; chunking keeps each RPC burst modest without inventing a
	// wall-clock budget for the whole event.
	ketoWriteChunkSize = 32
)

// isPermanentError returns true for errors that should not be retried inside
// one handler execution. Stateful reconcilers record these failures before
// acknowledging asynchronous events; startup reconciliation still fails closed.
func isPermanentError(err error) bool {
	if err == nil {
		return false
	}

	// GORM record-not-found: the DB row was deleted between emit and execute.
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return true
	}

	// gRPC status codes that indicate bad data or missing resources.
	if st, ok := status.FromError(err); ok {
		switch st.Code() {
		case codes.NotFound,
			codes.InvalidArgument,
			codes.AlreadyExists,
			codes.PermissionDenied,
			codes.Unauthenticated,
			codes.FailedPrecondition,
			codes.Unimplemented:
			return true
		}
	}

	// Unwrap AuthzServiceError and check the inner gRPC status.
	var authzErr *authorizer.AuthzServiceError
	if errors.As(err, &authzErr) {
		return isPermanentError(authzErr.Unwrap())
	}

	return false
}

// writeTuplesWithRetry wraps an authorizer WriteTuples call with bounded
// retries for transient errors and immediate exit for permanent ones. Errors
// are returned to the event manager so failed mutations are never acknowledged
// as successful; queue retry/dead-letter policy and periodic reconciliation
// provide bounded recovery.
//
// There is no wall-clock budget here: queue consumers (push or pull) run until
// the handler returns. Outbound Keto RPCs are bounded by the authorizer's
// transport client, not by micro-timeouts in this package.
func writeTuplesWithRetry(ctx context.Context, eventName string, fn func(ctx context.Context) error) error {
	logger := util.Log(ctx).WithField("event", eventName)

	var lastErr error
	for attempt := 1; attempt <= maxKetoRetries; attempt++ {
		lastErr = fn(ctx)
		if lastErr == nil {
			return nil
		}

		if isPermanentError(lastErr) {
			logger.WithError(lastErr).WithField("attempt", attempt).
				Error("authorization mutation rejected")
			return lastErr
		}

		if attempt < maxKetoRetries {
			delay := ketoRetryBaseDelay * time.Duration(1<<(attempt-1))
			logger.WithError(lastErr).WithFields(map[string]any{
				"attempt":    attempt,
				"next_delay": delay,
			}).Warn("transient error in authz sync — retrying")

			select {
			case <-ctx.Done():
				logger.WithError(ctx.Err()).Warn("context cancelled during retry backoff")
				return ctx.Err()
			case <-time.After(delay):
			}
		}
	}

	// All retries exhausted. Return the cause so the event is not falsely ACKed.
	logger.WithError(lastErr).WithField("max_retries", maxKetoRetries).
		Error("authorization mutation failed after bounded retries")
	return lastErr
}

// writeTupleChunks writes relation tuples in fixed-size chunks so each
// authorizer.WriteTuples call stays short (existence-check + insert).
// Chunks are independently retried; completed chunks are not re-written
// on a later chunk failure (WriteTuples is idempotent).
func writeTupleChunks(
	ctx context.Context,
	eventName string,
	tuples []security.RelationTuple,
	write func(ctx context.Context, chunk []security.RelationTuple) error,
) error {
	if len(tuples) == 0 {
		return nil
	}
	for i := 0; i < len(tuples); i += ketoWriteChunkSize {
		end := i + ketoWriteChunkSize
		if end > len(tuples) {
			end = len(tuples)
		}
		chunk := tuples[i:end]
		chunkName := eventName
		if len(tuples) > ketoWriteChunkSize {
			chunkName = eventName + ".chunk"
		}
		if err := writeTuplesWithRetry(ctx, chunkName, func(ctx context.Context) error {
			return write(ctx, chunk)
		}); err != nil {
			return err
		}
	}
	return nil
}

// writeTuplesSkippingUnknown writes tuples like writeTupleChunks, for syncs
// that write role tuples across every registered namespace. A service can
// register a namespace before Keto's schema (the production OPL) defines it,
// or bind a role whose relation the schema lacks; Keto then refuses every
// chunk holding one of its tuples. Such a chunk is written once more, tuple
// by tuple, with no further retry. A tuple Keto refuses as undefined
// (isUndefinedRelation) is skipped only when skippable accepts its namespace
// (a registered service namespace); the others are written, so one schema gap
// neither fails the sync nor has the event redelivered. A refusal in any
// other namespace (tenancy's own, always in the schema, where InvalidArgument
// means a malformed tuple) and every other error (availability, credentials,
// permission) is returned.
func writeTuplesSkippingUnknown(
	ctx context.Context,
	eventName string,
	tuples []security.RelationTuple,
	skippable func(namespace string) bool,
	write func(ctx context.Context, chunk []security.RelationTuple) error,
) error {
	for start := 0; start < len(tuples); start += ketoWriteChunkSize {
		chunk := tuples[start:min(start+ketoWriteChunkSize, len(tuples))]
		err := writeTupleChunks(ctx, eventName, chunk, write)
		if err == nil {
			continue
		}
		if !isUndefinedRelation(err) {
			return err
		}
		for _, tuple := range chunk {
			tupleErr := write(ctx, []security.RelationTuple{tuple})
			if tupleErr == nil {
				continue
			}
			if !isUndefinedRelation(tupleErr) || !skippable(tuple.Object.Namespace) {
				return tupleErr
			}
			logSkippedTuple(ctx, eventName, tuple, tupleErr)
		}
	}
	return nil
}

// logSkippedTuple records a tuple skipped for a schema gap: a namespace Keto
// does not know (NotFound) is a warning; InvalidArgument, which can also mean
// a malformed tuple, is an error.
func logSkippedTuple(ctx context.Context, eventName string, tuple security.RelationTuple, err error) {
	entry := util.Log(ctx).WithError(err).WithFields(map[string]any{
		"event":     eventName,
		"namespace": tuple.Object.Namespace,
		"relation":  tuple.Relation,
	})
	if status.Code(unwrapAuthzError(err)) == codes.InvalidArgument {
		entry.Error("authorization tuple skipped: Keto refuses its relation")
		return
	}
	entry.Warn("authorization tuple skipped: Keto's schema does not define its namespace")
}

// anyNamespace accepts every namespace.
func anyNamespace(string) bool { return true }

// skippableServiceNamespaces accepts the namespaces services registered,
// except tenancy's own (tenancy_access and service_tenancy), which are always
// in Keto's schema.
func skippableServiceNamespaces(registered []*models.ServiceNamespace) func(namespace string) bool {
	names := make(map[string]struct{}, len(registered))
	for _, namespace := range registered {
		names[namespace.Namespace] = struct{}{}
	}
	delete(names, authz.NamespaceTenancyAccess)
	delete(names, authz.NamespaceTenancy)
	return func(namespace string) bool {
		_, ok := names[namespace]
		return ok
	}
}

// DeleteTuplesSkippingUndefined deletes tuples in chunks, skipping (and
// logging) any whose relation or namespace Keto's schema lacks; any other
// failure is returned.
func DeleteTuplesSkippingUndefined(
	ctx context.Context, name string, tuples []security.RelationTuple, auth security.Authorizer,
) error {
	return writeTuplesSkippingUnknown(ctx, name, tuples, anyNamespace, auth.DeleteTuples)
}
