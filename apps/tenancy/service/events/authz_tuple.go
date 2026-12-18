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
	"fmt"
	"slices"
	"strings"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"

	"github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
)

const (
	EventKeyAuthzTupleWrite  = "authorization.tuple.write"
	EventKeyAuthzTupleDelete = "authorization.tuple.delete"
)

// TupleData is a JSON-serializable representation of a security.RelationTuple.
type TupleData struct {
	ObjectNamespace  string `json:"object_namespace"`
	ObjectID         string `json:"object_id"`
	Relation         string `json:"relation"`
	SubjectNamespace string `json:"subject_namespace"`
	SubjectID        string `json:"subject_id"`
	SubjectRelation  string `json:"subject_relation,omitempty"`
}

// TuplePayload is the event payload carrying tuples to write or delete.
type TuplePayload struct {
	Tuples []TupleData `json:"tuples"`
	// Resync, on a delete, names whose access to sync once the tuples are
	// gone. Events queued before this field existed lack it, and a handler
	// that does not know it only deletes.
	Resync *AccessKey `json:"resync,omitempty"`
}

// AccessKey names a person's access to a partition the way its tuples do:
// whichever access record is the live one.
type AccessKey struct {
	PartitionID string `json:"partition_id"`
	ProfileID   string `json:"profile_id"`
}

// DeleteAndResyncPayload deletes tuples of the access, then syncs the access
// its profile has to the partition by then. Tuples are keyed by profile and
// partition, so a delete that arrives late can hit what the person was given
// again in the meantime; the sync writes that back.
func DeleteAndResyncPayload(access *models.Access, tuples []security.RelationTuple) *TuplePayload {
	payload := TuplesToPayload(tuples)
	payload.Resync = &AccessKey{PartitionID: access.PartitionID, ProfileID: access.ProfileID}
	return payload
}

// TuplesToPayload converts security.RelationTuples to a TuplePayload for event emission.
func TuplesToPayload(tuples []security.RelationTuple) *TuplePayload {
	data := make([]TupleData, len(tuples))
	for i, t := range tuples {
		data[i] = TupleData{
			ObjectNamespace:  t.Object.Namespace,
			ObjectID:         t.Object.ID,
			Relation:         t.Relation,
			SubjectNamespace: t.Subject.Namespace,
			SubjectID:        t.Subject.ID,
			SubjectRelation:  t.Subject.Relation,
		}
	}
	return &TuplePayload{Tuples: data}
}

func payloadToTuples(p *TuplePayload) []security.RelationTuple {
	tuples := make([]security.RelationTuple, len(p.Tuples))
	for i, d := range p.Tuples {
		tuples[i] = security.RelationTuple{
			Object:   security.ObjectRef{Namespace: d.ObjectNamespace, ID: d.ObjectID},
			Relation: d.Relation,
			Subject:  security.SubjectRef{Namespace: d.SubjectNamespace, ID: d.SubjectID, Relation: d.SubjectRelation},
		}
	}
	return tuples
}

// --- TupleWriteEvent ---

// TupleWriteEvent writes tuples as they are queued, for grants with no row
// behind them (GrantPermission). A person's access has rows, and its tuples
// follow them through the access sync; see Execute.
type TupleWriteEvent struct {
	authorizer security.Authorizer
	accessSync *AuthzAccessSyncEvent
}

func NewTupleWriteEventHandler(auth security.Authorizer, accessSync *AuthzAccessSyncEvent) events.EventI {
	return &TupleWriteEvent{authorizer: auth, accessSync: accessSync}
}

func (e *TupleWriteEvent) Name() string {
	return EventKeyAuthzTupleWrite
}

func (e *TupleWriteEvent) PayloadType() any {
	return &TuplePayload{}
}

func (e *TupleWriteEvent) Validate(_ context.Context, payload any) error {
	p, ok := payload.(*TuplePayload)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *TuplePayload got %T", payload)
	}
	if len(p.Tuples) == 0 {
		return errors.New("tuple payload must contain at least one tuple")
	}
	return nil
}

func (e *TupleWriteEvent) Execute(ctx context.Context, payload any) error {
	p, ok := payload.(*TuplePayload)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *TuplePayload got %T", payload)
	}

	// Releases before access syncs replaced these writes queued the tuples of
	// an access and its roles here. Such an event may outlive what it grants,
	// so its tuples are not written: the access the person has by now is
	// synced instead, and with none there is nothing to write.
	var tuples []security.RelationTuple
	var accesses []AccessKey
	for _, tuple := range payloadToTuples(p) {
		key, ok := accessKeyOf(tuple)
		if !ok {
			tuples = append(tuples, tuple)
		} else if !slices.Contains(accesses, key) {
			accesses = append(accesses, key)
		}
	}

	util.Log(ctx).WithFields(map[string]any{"count": len(tuples), "accesses": len(accesses)}).
		Debug("writing authorization tuples")

	if err := writeTupleChunks(ctx, e.Name(), tuples, e.authorizer.WriteTuples); err != nil {
		return err
	}
	if len(accesses) > 0 && e.accessSync == nil {
		return errors.New("tuple write holds access tuples, but no access sync is configured")
	}
	for _, key := range accesses {
		if err := e.accessSync.SyncLiveAccess(ctx, key.PartitionID, key.ProfileID); err != nil {
			return err
		}
	}
	return nil
}

// accessKeyOf returns whose access a tuple belongs to when it is one an access
// row or its roles imply: a relation of a profile on a tenant/partition. A
// direct permission grant (granted_*) has no row and is not one.
func accessKeyOf(tuple security.RelationTuple) (AccessKey, bool) {
	_, partitionID, ok := strings.Cut(tuple.Object.ID, "/")
	if !ok || partitionID == "" || tuple.Subject.Namespace != authz.NamespaceProfile || tuple.Subject.Relation != "" ||
		strings.HasPrefix(tuple.Relation, authz.GrantedRelation("")) {
		return AccessKey{}, false
	}
	return AccessKey{PartitionID: partitionID, ProfileID: tuple.Subject.ID}, true
}

// --- TupleDeleteEvent ---

type TupleDeleteEvent struct {
	authorizer security.Authorizer
	accessSync *AuthzAccessSyncEvent
}

// NewTupleDeleteEventHandler deletes tuples; accessSync syncs the access a
// payload names in Resync.
func NewTupleDeleteEventHandler(auth security.Authorizer, accessSync *AuthzAccessSyncEvent) events.EventI {
	return &TupleDeleteEvent{authorizer: auth, accessSync: accessSync}
}

func (e *TupleDeleteEvent) Name() string {
	return EventKeyAuthzTupleDelete
}

func (e *TupleDeleteEvent) PayloadType() any {
	return &TuplePayload{}
}

func (e *TupleDeleteEvent) Validate(_ context.Context, payload any) error {
	p, ok := payload.(*TuplePayload)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *TuplePayload got %T", payload)
	}
	if len(p.Tuples) == 0 {
		return errors.New("tuple payload must contain at least one tuple")
	}
	return nil
}

func (e *TupleDeleteEvent) Execute(ctx context.Context, payload any) error {
	p, ok := payload.(*TuplePayload)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *TuplePayload got %T", payload)
	}

	tuples := payloadToTuples(p)

	util.Log(ctx).WithField("count", len(tuples)).Debug("deleting authorization tuples")

	if err := writeTupleChunks(ctx, e.Name(), tuples, e.authorizer.DeleteTuples); err != nil {
		return err
	}
	if p.Resync == nil {
		return nil
	}
	// An error redelivers the event: deleting again and syncing again is safe.
	if e.accessSync == nil {
		return errors.New("tuple delete asks for an access sync, but none is configured")
	}
	return e.accessSync.SyncLiveAccess(ctx, p.Resync.PartitionID, p.Resync.ProfileID)
}
