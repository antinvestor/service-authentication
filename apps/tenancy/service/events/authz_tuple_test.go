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
	"encoding/json"
	"testing"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/stretchr/testify/suite"
)

type AuthzTupleTestSuite struct {
	suite.Suite
}

// --- TuplesToPayload ---

func (s *AuthzTupleTestSuite) TestTuplesToPayload() {
	tuples := []security.RelationTuple{
		{
			Object:   security.ObjectRef{Namespace: "ns1", ID: "obj1"},
			Relation: "rel1",
			Subject:  security.SubjectRef{Namespace: "ns2", ID: "sub1", Relation: "member"},
		},
		{
			Object:   security.ObjectRef{Namespace: "ns3", ID: "obj2"},
			Relation: "rel2",
			Subject:  security.SubjectRef{Namespace: "ns4", ID: "sub2"},
		},
	}

	payload := TuplesToPayload(tuples)
	s.Len(payload.Tuples, 2)
	s.Equal("ns1", payload.Tuples[0].ObjectNamespace)
	s.Equal("obj1", payload.Tuples[0].ObjectID)
	s.Equal("rel1", payload.Tuples[0].Relation)
	s.Equal("ns2", payload.Tuples[0].SubjectNamespace)
	s.Equal("sub1", payload.Tuples[0].SubjectID)
	s.Equal("member", payload.Tuples[0].SubjectRelation)

	s.Equal("ns3", payload.Tuples[1].ObjectNamespace)
	s.Equal("", payload.Tuples[1].SubjectRelation)
}

func (s *AuthzTupleTestSuite) TestTuplesToPayload_Empty() {
	payload := TuplesToPayload(nil)
	s.Empty(payload.Tuples)
}

// --- payloadToTuples ---

func (s *AuthzTupleTestSuite) TestPayloadToTuples() {
	p := &TuplePayload{
		Tuples: []TupleData{
			{
				ObjectNamespace:  "ns1",
				ObjectID:         "obj1",
				Relation:         "rel1",
				SubjectNamespace: "ns2",
				SubjectID:        "sub1",
				SubjectRelation:  "member",
			},
		},
	}

	tuples := payloadToTuples(p)
	s.Len(tuples, 1)
	s.Equal("ns1", tuples[0].Object.Namespace)
	s.Equal("obj1", tuples[0].Object.ID)
	s.Equal("rel1", tuples[0].Relation)
	s.Equal("ns2", tuples[0].Subject.Namespace)
	s.Equal("sub1", tuples[0].Subject.ID)
	s.Equal("member", tuples[0].Subject.Relation)
}

// --- TupleWriteEvent ---

func (s *AuthzTupleTestSuite) TestTupleWriteEvent_Name() {
	e := NewTupleWriteEventHandler(nil, nil)
	s.Equal(EventKeyAuthzTupleWrite, e.Name())
}

func (s *AuthzTupleTestSuite) TestTupleWriteEvent_PayloadType() {
	e := NewTupleWriteEventHandler(nil, nil)
	s.IsType(&TuplePayload{}, e.PayloadType())
}

func (s *AuthzTupleTestSuite) TestTupleWriteEvent_Validate_Valid() {
	e := NewTupleWriteEventHandler(nil, nil)
	p := &TuplePayload{Tuples: []TupleData{{ObjectNamespace: "ns"}}}
	s.NoError(e.Validate(context.Background(), p))
}

func (s *AuthzTupleTestSuite) TestTupleWriteEvent_Validate_Empty() {
	e := NewTupleWriteEventHandler(nil, nil)
	s.Error(e.Validate(context.Background(), &TuplePayload{}))
}

func (s *AuthzTupleTestSuite) TestTupleWriteEvent_Validate_WrongType() {
	e := NewTupleWriteEventHandler(nil, nil)
	s.Error(e.Validate(context.Background(), "wrong"))
}

// --- TupleDeleteEvent ---

func (s *AuthzTupleTestSuite) TestTupleDeleteEvent_Name() {
	e := NewTupleDeleteEventHandler(nil, nil)
	s.Equal(EventKeyAuthzTupleDelete, e.Name())
}

func (s *AuthzTupleTestSuite) TestTupleDeleteEvent_PayloadType() {
	e := NewTupleDeleteEventHandler(nil, nil)
	s.IsType(&TuplePayload{}, e.PayloadType())
}

func (s *AuthzTupleTestSuite) TestTupleDeleteEvent_Validate_Valid() {
	e := NewTupleDeleteEventHandler(nil, nil)
	p := &TuplePayload{Tuples: []TupleData{{ObjectNamespace: "ns"}}}
	s.NoError(e.Validate(context.Background(), p))
}

func (s *AuthzTupleTestSuite) TestTupleDeleteEvent_Validate_Empty() {
	e := NewTupleDeleteEventHandler(nil, nil)
	s.Error(e.Validate(context.Background(), &TuplePayload{}))
}

func (s *AuthzTupleTestSuite) TestTupleDeleteEvent_Validate_WrongType() {
	e := NewTupleDeleteEventHandler(nil, nil)
	s.Error(e.Validate(context.Background(), 42))
}

// --- Roundtrip ---

func (s *AuthzTupleTestSuite) TestRoundtrip_TuplesToPayloadToTuples() {
	original := []security.RelationTuple{
		{
			Object:   security.ObjectRef{Namespace: "tenancy_access", ID: "t1/p1"},
			Relation: "member",
			Subject:  security.SubjectRef{Namespace: "profile_user", ID: "prof-1"},
		},
		{
			Object:   security.ObjectRef{Namespace: "tenancy_access", ID: "t1/child"},
			Relation: "member",
			Subject:  security.SubjectRef{Namespace: "tenancy_access", ID: "t1/parent", Relation: "member"},
		},
	}

	payload := TuplesToPayload(original)
	result := payloadToTuples(payload)

	s.Len(result, 2)
	for i, t := range result {
		s.Equal(original[i].Object.Namespace, t.Object.Namespace)
		s.Equal(original[i].Object.ID, t.Object.ID)
		s.Equal(original[i].Relation, t.Relation)
		s.Equal(original[i].Subject.Namespace, t.Subject.Namespace)
		s.Equal(original[i].Subject.ID, t.Subject.ID)
		s.Equal(original[i].Subject.Relation, t.Subject.Relation)
	}
}

func TestAuthzTuple(t *testing.T) {
	suite.Run(t, new(AuthzTupleTestSuite))
}

// During a rollout a pod of the previous release may take a delete that asks
// for a resync: it reads the same tuples and ignores the key.
func (s *AuthzTupleTestSuite) TestDeleteAndResyncPayload_ReadableByAnOlderRelease() {
	access := &models.Access{ProfileID: "person", BaseModel: data.BaseModel{TenantID: "t", PartitionID: "p"}}
	tuples := []security.RelationTuple{authz.BuildAccessTuple("t/p", access.ProfileID)}
	raw, err := json.Marshal(DeleteAndResyncPayload(access, tuples))
	s.Require().NoError(err)

	var older struct {
		Tuples []TupleData `json:"tuples"`
	}
	s.Require().NoError(json.Unmarshal(raw, &older))
	s.Equal(tuples, payloadToTuples(&TuplePayload{Tuples: older.Tuples}))

	var current TuplePayload
	s.Require().NoError(json.Unmarshal(raw, &current))
	s.Equal(&AccessKey{PartitionID: "p", ProfileID: "person"}, current.Resync)
}
