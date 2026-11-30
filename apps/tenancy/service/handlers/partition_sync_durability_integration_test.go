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

package handlers_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	aconfig "github.com/antinvestor/service-authentication/apps/tenancy/config"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/frame/v3/security"
	"github.com/stretchr/testify/suite"
)

// failingEmitter refuses every emit, standing in for a queue outage.
type failingEmitter struct {
	fevents.Manager
	attempts atomic.Int32
}

func (f *failingEmitter) Emit(context.Context, string, any) error {
	f.attempts.Add(1)
	return errors.New("queue unavailable")
}

// PartitionSyncDurabilityTestSuite has its own service so that no other
// test's partition events can reach the policies it inspects.
type PartitionSyncDurabilityTestSuite struct {
	tests.BaseTestSuite
}

func TestPartitionSyncDurabilityTestSuite(t *testing.T) {
	suite.Run(t, new(PartitionSyncDurabilityTestSuite))
}

func (s *PartitionSyncDurabilityTestSuite) SetupSuite() {
	s.BaseTestSuite.SetupSuite()
	s.CreateSuiteService()
	applyATSPolicy(&s.BaseTestSuite)
}

// A workspace whose authorization event was lost at creation still receives
// service_ats's grants from the periodic repair.
func (s *PartitionSyncDurabilityTestSuite) TestWorkspaceGrantsSurviveLostCreateEvent() {
	deps := s.SuiteDeps
	cfg := s.SuiteSvc.Config().(*aconfig.TenancyConfig)
	emitter := &failingEmitter{Manager: s.SuiteSvc.EventsManager()}
	partitions := business.NewPartitionBusiness(*cfg, emitter, deps.TenantRepo, deps.PartitionRepo,
		deps.PartitionRoleRepo, deps.AccessRepo, deps.ClientRepo, deps.ServiceAccountRepo)

	workspace, err := partitions.CreatePartition(atsClaims(&s.BaseTestSuite), &tenancyv1.CreatePartitionRequest{
		TenantId: stawiCVTenantID, ParentId: hireContainerID, Name: "Lost event workspace",
	})
	s.Require().NoError(err, "the partition is committed even though its event is lost")
	s.Equal(int32(1), emitter.attempts.Load())
	s.False(atsAllowed(&s.BaseTestSuite, "service_calendar", stawiCVTenantID, workspace.GetId(), "calendar_booking_manage"),
		"nothing re-applied the policy yet")

	// The periodic repair re-queues every policy; its reconciliation rebuilds
	// the container's descendants from the database.
	repairCtx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	s.Require().NoError(business.ReQueueServiceAccountPolicies(repairCtx, deps.ServiceAccountRepo,
		deps.AuthorizationPolicyRepo, s.SuiteSvc.EventsManager(), data.NewSearchQuery(data.WithSearchLimit(1000))))
	s.Require().Eventually(func() bool {
		return atsAllowed(&s.BaseTestSuite, "service_calendar", stawiCVTenantID, workspace.GetId(), "calendar_booking_manage") &&
			atsAllowed(&s.BaseTestSuite, "service_tenancy", stawiCVTenantID, workspace.GetId(), "partition_manage")
	}, 60*time.Second, 250*time.Millisecond, "the repair grants the workspace")
}
