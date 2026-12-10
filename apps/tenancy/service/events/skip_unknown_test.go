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
	"fmt"
	"testing"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/security/authorizer"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// schemaKeto stands in for Keto: a write holding any tuple of a namespace in
// failing fails whole with that namespace's error; others are stored.
type schemaKeto struct {
	failing map[string]error
	stored  []security.RelationTuple
	calls   map[string]int
}

func (k *schemaKeto) write(_ context.Context, chunk []security.RelationTuple) error {
	for _, tuple := range chunk {
		k.calls[tuple.Object.Namespace]++
	}
	for _, tuple := range chunk {
		if err, ok := k.failing[tuple.Object.Namespace]; ok {
			return err
		}
	}
	k.stored = append(k.stored, chunk...)
	return nil
}

func roleTuples(namespaces ...string) []security.RelationTuple {
	tuples := make([]security.RelationTuple, 0, len(namespaces))
	for _, namespace := range namespaces {
		tuples = append(tuples, security.RelationTuple{
			Object:   security.ObjectRef{Namespace: namespace, ID: "t/p"},
			Relation: "admin",
			Subject:  security.SubjectRef{Namespace: security.NamespaceProfile, ID: "profile"},
		})
	}
	return tuples
}

func storedNamespaces(tuples []security.RelationTuple) []string {
	out := make([]string, 0, len(tuples))
	for _, tuple := range tuples {
		out = append(out, tuple.Object.Namespace)
	}
	return out
}

// registered is the skip predicate for a registry holding the service
// namespaces the tests use, and tenancy's own namespaces.
func registered() func(string) bool {
	names := []string{"service_a", "service_b", "service_c", "service_missing",
		authz.NamespaceTenancyAccess, authz.NamespaceTenancy}
	namespaces := make([]*models.ServiceNamespace, 0, len(names))
	for _, name := range names {
		namespaces = append(namespaces, &models.ServiceNamespace{Namespace: name})
	}
	return skippableServiceNamespaces(namespaces)
}

func TestWriteTuplesSkippingUnknown(t *testing.T) {
	unknown := authorizer.NewAuthzServiceError("write_tuples", status.Error(codes.NotFound, "namespace not found"))
	cases := []struct {
		name       string
		failing    map[string]error
		tuples     []string
		wantErr    bool
		wantStored []string
		// maxMissingCalls bounds the writes that touched the failing
		// namespace: the chunk once, then the tuple once.
		maxMissingCalls int
	}{
		{
			name:       "every namespace known",
			wantStored: []string{"service_a", "service_missing", "service_b", "service_c"},
		},
		{
			name:            "unknown namespace is skipped",
			failing:         map[string]error{"service_missing": unknown},
			wantStored:      []string{"service_a", "service_b", "service_c"},
			maxMissingCalls: 2,
		},
		{
			name:            "undefined relation is skipped",
			failing:         map[string]error{"service_missing": status.Error(codes.InvalidArgument, "relation not defined")},
			wantStored:      []string{"service_a", "service_b", "service_c"},
			maxMissingCalls: 2,
		},
		{
			name:    "malformed tuple in tenancy_access is returned",
			failing: map[string]error{authz.NamespaceTenancyAccess: status.Error(codes.InvalidArgument, "empty object id")},
			tuples:  []string{"service_a", authz.NamespaceTenancyAccess, "service_b"},
			wantErr: true,
		},
		{
			name:    "service_tenancy is never skipped",
			failing: map[string]error{authz.NamespaceTenancy: unknown},
			tuples:  []string{"service_a", authz.NamespaceTenancy, "service_b"},
			wantErr: true,
		},
		{
			name:    "unregistered namespace is not skipped",
			failing: map[string]error{"service_stray": unknown},
			tuples:  []string{"service_a", "service_stray", "service_b"},
			wantErr: true,
		},
		{
			name:    "permission denied is returned",
			failing: map[string]error{"service_missing": status.Error(codes.PermissionDenied, "denied")},
			wantErr: true,
		},
		{
			name: "unauthenticated is returned",
			failing: map[string]error{"service_missing": authorizer.NewAuthzServiceError("write_tuples",
				status.Error(codes.Unauthenticated, "bad credentials"))},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			keto := &schemaKeto{failing: tc.failing, calls: map[string]int{}}
			names := tc.tuples
			if names == nil {
				names = []string{"service_a", "service_missing", "service_b", "service_c"}
			}

			err := writeTuplesSkippingUnknown(context.Background(), "test", roleTuples(names...), registered(), keto.write)

			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.ElementsMatch(t, tc.wantStored, storedNamespaces(keto.stored))
			if tc.failing != nil {
				require.LessOrEqual(t, keto.calls["service_missing"], tc.maxMissingCalls,
					"the failing tuple is written at most once more, never retried")
			}
		})
	}
}

// Chunks after the one holding an unknown namespace are still written.
func TestWriteTuplesSkippingUnknown_LaterChunksWritten(t *testing.T) {
	keto := &schemaKeto{
		failing: map[string]error{"service_missing": status.Error(codes.NotFound, "namespace not found")},
		calls:   map[string]int{},
	}
	namespaces := []string{"service_missing"}
	for i := range ketoWriteChunkSize * 2 {
		namespaces = append(namespaces, fmt.Sprintf("service_%d", i))
	}

	require.NoError(t, writeTuplesSkippingUnknown(context.Background(), "test", roleTuples(namespaces...),
		anyNamespace, keto.write))
	require.Len(t, keto.stored, ketoWriteChunkSize*2)
}

// A transient error on the tuple-by-tuple pass is returned, not retried in a
// loop: the event is redelivered under the queue's own policy.
func TestWriteTuplesSkippingUnknown_TransientOnRetryReturns(t *testing.T) {
	calls := 0
	write := func(_ context.Context, chunk []security.RelationTuple) error {
		calls++
		if len(chunk) > 1 {
			return status.Error(codes.NotFound, "namespace not found")
		}
		return status.Error(codes.Unavailable, "keto down")
	}
	err := writeTuplesSkippingUnknown(context.Background(), "test", roleTuples("service_a", "service_b"), registered(), write)
	require.Error(t, err)
	require.Equal(t, codes.Unavailable, status.Code(err))
	require.Equal(t, 2, calls, "one chunk write, then one tuple write that fails")
}
