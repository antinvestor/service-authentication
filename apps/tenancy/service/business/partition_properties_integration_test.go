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

package business_test

import (
	"context"
	"sync"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	aconfig "github.com/antinvestor/service-authentication/apps/tenancy/config"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"google.golang.org/protobuf/types/known/structpb"
)

// recordedEvents records emitted events instead of queueing them.
type recordedEvents struct {
	fevents.Manager
	mu      sync.Mutex
	emitted []recordedEvent
}

type recordedEvent struct {
	name    string
	payload any
}

func (r *recordedEvents) Emit(_ context.Context, name string, payload any) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.emitted = append(r.emitted, recordedEvent{name: name, payload: payload})
	return nil
}

func (r *recordedEvents) all() []recordedEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedEvent(nil), r.emitted...)
}

// partitionUpdated returns the recorded tenancy.partition.updated events.
func (r *recordedEvents) partitionUpdated() []recordedEvent {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []recordedEvent
	for _, event := range r.emitted {
		if event.name == events.EventKeyPartitionUpdated {
			out = append(out, event)
		}
	}
	return out
}

// propertiesFixture creates a partition with stored properties and a
// partition business whose events are recorded.
func (s *BusinessTestSuite) propertiesFixture(
	stored map[string]any,
) (context.Context, business.PartitionBusiness, *recordedEvents, *models.Partition) {
	deps := s.SuiteDeps
	tenant := s.createTestTenant("Props")
	partitionID := util.IDString()
	partition := &models.Partition{
		Name:       "Props partition",
		Properties: data.JSONMap(stored),
		BaseModel:  data.BaseModel{ID: partitionID, TenantID: tenant.GetID(), PartitionID: partitionID},
	}
	s.Require().NoError(deps.PartitionRepo.Create(s.SuiteCtx, partition))

	recorder := &recordedEvents{}
	cfg := s.SuiteSvc.Config().(*aconfig.TenancyConfig)
	partitionBusiness := business.NewPartitionBusiness(*cfg, recorder, deps.TenantRepo, deps.PartitionRepo,
		deps.PartitionRoleRepo, deps.AccessRepo, deps.ClientRepo, deps.ServiceAccountRepo)
	ctx := s.WithAuthClaims(s.SuiteCtx, tenant.GetID(), partitionID, util.IDString())
	return ctx, partitionBusiness, recorder, partition
}

func mustStruct(values map[string]any) *structpb.Struct {
	out, err := structpb.NewStruct(values)
	if err != nil {
		panic(err)
	}
	return out
}

func (s *BusinessTestSuite) TestUpdatePartition_MergesSetsAndDeletesProperties() {
	ctx, partitionBusiness, recorder, partition := s.propertiesFixture(map[string]any{
		"keep": "kept", "branding_name": "Old", "support_email": "old@stawi.org",
	})

	updated, err := partitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id: partition.GetID(),
		Properties: mustStruct(map[string]any{
			"branding_name": "New", "support_email": nil, "locale": "en-KE",
		}),
	})
	s.Require().NoError(err)

	stored, err := s.SuiteDeps.PartitionRepo.GetByID(security.SkipTenancyChecksOnClaims(ctx), partition.GetID())
	s.Require().NoError(err)
	s.Equal("kept", stored.Properties["keep"], "keys left out keep their value")
	s.Equal("New", stored.Properties["branding_name"], "keys present are set")
	s.Equal("en-KE", stored.Properties["locale"])
	s.NotContains(stored.Properties, "support_email", "a null value deletes the key")
	s.NotContains(updated.GetProperties().AsMap(), "support_email")

	updatedEvents := recorder.partitionUpdated()
	s.Require().Len(updatedEvents, 1)
	payload, ok := updatedEvents[0].payload.(data.JSONMap)
	s.Require().True(ok, "payload is %T", updatedEvents[0].payload)
	s.Equal(partition.GetID(), payload["partition_id"])
	s.Equal(partition.TenantID, payload["tenant_id"])
	s.Equal([]string{"branding_name", "locale", "support_email"}, payload["changed_keys"])
}

func (s *BusinessTestSuite) TestUpdatePartition_FullMapCallersStillWork() {
	ctx, partitionBusiness, _, partition := s.propertiesFixture(map[string]any{"a": "1", "b": "2"})

	_, err := partitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id: partition.GetID(), Properties: mustStruct(map[string]any{"a": "1", "b": "3"}),
	})
	s.Require().NoError(err)

	stored, err := s.SuiteDeps.PartitionRepo.GetByID(security.SkipTenancyChecksOnClaims(ctx), partition.GetID())
	s.Require().NoError(err)
	s.Equal("1", stored.Properties["a"])
	s.Equal("3", stored.Properties["b"])
}

func (s *BusinessTestSuite) TestUpdatePartition_NoChangeEmitsNoEvent() {
	ctx, partitionBusiness, recorder, partition := s.propertiesFixture(map[string]any{"a": "1"})

	_, err := partitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id: partition.GetID(), Properties: mustStruct(map[string]any{"a": "1"}),
	})
	s.Require().NoError(err)
	s.Empty(recorder.partitionUpdated())
}

func (s *BusinessTestSuite) TestUpdatePartition_NameChangeIsReported() {
	ctx, partitionBusiness, recorder, partition := s.propertiesFixture(map[string]any{"a": "1"})

	_, err := partitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id: partition.GetID(), Name: "Renamed partition",
	})
	s.Require().NoError(err)
	updatedEvents := recorder.partitionUpdated()
	s.Require().Len(updatedEvents, 1)
	payload := updatedEvents[0].payload.(data.JSONMap)
	s.Equal([]string{"name"}, payload["changed_fields"])
	s.Empty(payload["changed_keys"])
}

func (s *BusinessTestSuite) TestUpdatePartition_RejectsInvalidBrandingAndStoresNothing() {
	ctx, partitionBusiness, recorder, partition := s.propertiesFixture(map[string]any{
		"currencies": []any{"KES"}, "default_currency": "KES",
	})

	cases := map[string]map[string]any{
		"colour":             {"branding_primary_colour": "blue", "branding_name": "Ok"},
		"url":                {"privacy_policy_url": "http://stawi.org/privacy"},
		"email":              {"support_email": "nope"},
		"locale":             {"locale": "english"},
		"currency":           {"currencies": []any{"KES", "ZZZ"}},
		"default unlisted":   {"default_currency": "USD"},
		"list drops default": {"currencies": []any{"USD"}},
	}
	for name, props := range cases {
		_, err := partitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
			Id: partition.GetID(), Properties: mustStruct(props),
		})
		s.Require().ErrorIs(err, business.ErrInvalidPartitionProperties, name)
	}

	stored, err := s.SuiteDeps.PartitionRepo.GetByID(security.SkipTenancyChecksOnClaims(ctx), partition.GetID())
	s.Require().NoError(err)
	s.NotContains(stored.Properties, "branding_name", "a rejected update stores nothing")
	s.Equal("KES", stored.Properties["default_currency"])
	s.Equal(partition.Version, stored.Version)
	s.Empty(recorder.partitionUpdated())
}

func (s *BusinessTestSuite) TestCreatePartition_RejectsInvalidBranding() {
	_, partitionBusiness, _, _ := s.propertiesFixture(nil)
	tenant := s.createTestTenant("Branded create")
	ctx := s.WithAuthClaims(s.SuiteCtx, tenant.TenantID, tenant.PartitionID, util.IDString())

	_, err := partitionBusiness.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId:    tenant.GetID(),
		Name:        "Branded child",
		Description: "child with branding",
		Properties:  mustStruct(map[string]any{"branding_accent_colour": "#12"}),
	})
	s.Require().ErrorIs(err, business.ErrInvalidPartitionProperties)

	created, err := partitionBusiness.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId:    tenant.GetID(),
		Name:        "Branded child",
		Description: "child with branding",
		Properties: mustStruct(map[string]any{
			"branding_name": "Child", "branding_primary_colour": "#112233",
			"currencies": []any{"UGX", "USD"}, "default_currency": "UGX",
		}),
	})
	s.Require().NoError(err)
	s.Equal("#112233", created.GetProperties().AsMap()["branding_primary_colour"])
}

func (s *BusinessTestSuite) TestUpdatePartition_FullMapWithLegacyInvalidValueStillUpdates() {
	// A value stored before validation existed is re-sent unchanged by a
	// caller that sends the whole map; only the keys it changes are checked.
	ctx, partitionBusiness, _, partition := s.propertiesFixture(map[string]any{
		"branding_primary_colour": "red", "branding_name": "Old",
	})

	_, err := partitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id: partition.GetID(),
		Properties: mustStruct(map[string]any{
			"branding_primary_colour": "red", "branding_name": "New",
		}),
	})
	s.Require().NoError(err)

	stored, err := s.SuiteDeps.PartitionRepo.GetByID(security.SkipTenancyChecksOnClaims(ctx), partition.GetID())
	s.Require().NoError(err)
	s.Equal("New", stored.Properties["branding_name"])
	s.Equal("red", stored.Properties["branding_primary_colour"])

	_, err = partitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id: partition.GetID(), Properties: mustStruct(map[string]any{"branding_primary_colour": "blue"}),
	})
	s.Require().ErrorIs(err, business.ErrInvalidPartitionProperties, "changing it to another invalid value is refused")
}

func (s *BusinessTestSuite) TestUpdatePartition_TwoEditorsFromOneVersion() {
	ctx, partitionBusiness, _, partition := s.propertiesFixture(map[string]any{"a": "1"})
	got, err := partitionBusiness.GetPartition(ctx, &tenancyv1.GetPartitionRequest{Id: partition.GetID()})
	s.Require().NoError(err)
	version := got.GetVersion()
	s.Require().NotZero(version)

	first, err := partitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id: partition.GetID(), Properties: mustStruct(map[string]any{"a": "first"}), Version: version,
	})
	s.Require().NoError(err)
	s.Equal(version+1, first.GetVersion())

	_, err = partitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id: partition.GetID(), Properties: mustStruct(map[string]any{"a": "second"}), Version: version,
	})
	s.Require().ErrorIs(err, repository.ErrUpdateConflict, "the second editor's view is stale")

	stored, err := s.SuiteDeps.PartitionRepo.GetByID(security.SkipTenancyChecksOnClaims(ctx), partition.GetID())
	s.Require().NoError(err)
	s.Equal("first", stored.Properties["a"], "the stale update changes nothing")

	_, err = partitionBusiness.UpdatePartition(ctx, &tenancyv1.UpdatePartitionRequest{
		Id: partition.GetID(), Properties: mustStruct(map[string]any{"a": "third"}),
	})
	s.Require().NoError(err, "version 0 skips the check")
}
