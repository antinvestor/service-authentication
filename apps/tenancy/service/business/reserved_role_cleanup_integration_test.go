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
	"errors"
	"sync"

	"github.com/antinvestor/service-authentication/apps/tenancy/config"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/pkg/hydraadmin"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
)

// recordingRevoker records the subjects whose sessions were revoked and
// passes each call on to the real Hydra revoker.
type recordingRevoker struct {
	inner    business.SessionRevoker
	mu       sync.Mutex
	subjects []string
}

func (r *recordingRevoker) RevokeSubjectSessions(ctx context.Context, subject string) error {
	r.mu.Lock()
	r.subjects = append(r.subjects, subject)
	r.mu.Unlock()
	return r.inner.RevokeSubjectSessions(ctx, subject)
}

// seedRoleHolder plants an access holding the named partition roles, bypassing
// the name checks, as rows made before them would be.
func (s *BusinessTestSuite) seedRoleHolder(partition *models.Partition, roles ...*models.PartitionRole) *models.Access {
	access := &models.Access{
		ProfileID: util.IDString(),
		BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()},
	}
	s.Require().NoError(s.SuiteDeps.AccessRepo.Create(s.SuiteCtx, access))
	for _, role := range roles {
		s.Require().NoError(s.SuiteDeps.AccessRoleRepo.Create(s.SuiteCtx, &models.AccessRole{
			AccessID: access.GetID(), PartitionRoleID: role.GetID(),
			BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()},
		}))
	}
	return access
}

func (s *BusinessTestSuite) seedPartitionRole(partition *models.Partition, name string) *models.PartitionRole {
	role := &models.PartitionRole{
		Name:      name,
		BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()},
	}
	s.Require().NoError(s.SuiteDeps.PartitionRoleRepo.Create(s.SuiteCtx, role))
	return role
}

// relationsOf lists the relations profileID holds directly on object.
func (s *BusinessTestSuite) relationsOf(namespace, path, profileID string) []string {
	tuples, err := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).ListRelations(s.SuiteCtx,
		security.ObjectRef{Namespace: namespace, ID: path})
	s.Require().NoError(err)
	var relations []string
	for _, tuple := range tuples {
		if tuple.Subject.ID == profileID && tuple.Subject.Relation == "" {
			relations = append(relations, tuple.Relation)
		}
	}
	return relations
}

func (s *BusinessTestSuite) cleanupDeps(revoker business.SessionRevoker, mode string) business.ReservedRoleCleanupDeps {
	deps := s.SuiteDeps
	return business.ReservedRoleCleanupDeps{
		PartitionRoleRepo:    deps.PartitionRoleRepo,
		AccessRepo:           deps.AccessRepo,
		AccessRoleRepo:       deps.AccessRoleRepo,
		ServiceNamespaceRepo: deps.ServiceNamespaceRepo,
		ServiceAccountRepo:   deps.ServiceAccountRepo,
		Authorizer:           s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx),
		Sessions:             revoker,
		Mode:                 mode,
	}
}

// Partition roles made under reserved names before they were refused are
// retired with their access roles, the Keto tuples they produced are
// deleted while the holders' other tuples stay, and the holders' Hydra
// sessions are revoked. A second run finds nothing and changes nothing.
func (s *BusinessTestSuite) TestCleanupReservedRoles_RetiresRolesTuplesAndSessions() {
	tenant := s.createTestTenant("RRC")
	partition := s.createTestPartition(tenant.GetID())
	path := partition.TenantID + "/" + partition.GetID()
	internal := s.seedPartitionRole(partition, "Internal")
	service := s.seedPartitionRole(partition, "service")
	member := s.seedPartitionRole(partition, authz.RoleMember)
	reviewer := s.seedPartitionRole(partition, "reviewer")

	impersonator := s.seedRoleHolder(partition, internal, member)
	bridged := s.seedRoleHolder(partition, service)
	bystander := s.seedRoleHolder(partition, reviewer, member)

	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx)
	namespaces, err := s.SuiteDeps.ServiceNamespaceRepo.ListAll(s.SuiteCtx)
	s.Require().NoError(err)
	// The tuples the access sync wrote for these rows.
	var planted []security.RelationTuple
	for _, holder := range []struct {
		access *models.Access
		roles  []string
	}{
		{impersonator, []string{"Internal", authz.RoleMember}},
		{bridged, []string{"service"}},
		{bystander, []string{authz.RoleMember}},
	} {
		planted = append(planted, authz.BuildAccessTuple(path, holder.access.ProfileID))
		for _, role := range holder.roles {
			planted = append(planted, authz.BuildRoleTuples(path, holder.access.ProfileID, role, namespaces)...)
			planted = append(planted, legacyAccessTuple(path, holder.access.ProfileID, role))
		}
	}
	s.Require().NoError(auth.WriteTuples(s.SuiteCtx, planted))
	s.Contains(s.relationsOf(authz.NamespaceTenancyAccess, path, bridged.ProfileID), authz.RoleService)

	revoker := s.hydraRevoker()

	result, err := business.CleanupReservedRoles(s.SuiteCtx, s.cleanupDeps(revoker, business.ReservedRoleCleanupEnforce))
	s.Require().NoError(err)
	s.Equal(2, result.Roles)
	s.Equal(2, result.Accesses)
	s.Zero(result.Failures)
	s.ElementsMatch([]string{impersonator.ProfileID, bridged.ProfileID}, revoker.subjects)

	for _, role := range []*models.PartitionRole{internal, service} {
		_, getErr := s.SuiteDeps.PartitionRoleRepo.GetByID(s.SuiteCtx, role.GetID())
		s.Require().Error(getErr, "reserved role %s retired", role.Name)
	}
	names, err := s.SuiteDeps.AccessRoleRepo.RoleNamesByAccessIDs(s.SuiteCtx,
		[]string{impersonator.GetID(), bridged.GetID(), bystander.GetID()})
	s.Require().NoError(err)
	s.Equal([]string{authz.RoleMember}, names[impersonator.GetID()])
	s.Empty(names[bridged.GetID()])
	s.ElementsMatch([]string{authz.RoleMember, "reviewer"}, names[bystander.GetID()])

	s.NotContains(s.relationsOf(authz.NamespaceTenancyAccess, path, impersonator.ProfileID), "Internal")
	s.Contains(s.relationsOf(authz.NamespaceTenancyAccess, path, impersonator.ProfileID), authz.RoleMember,
		"the holder keeps its other tuples")
	s.NotContains(s.relationsOf(authz.NamespaceTenancyAccess, path, bridged.ProfileID), authz.RoleService)
	s.NotContains(s.relationsOf(authz.NamespaceTenancy, path, bridged.ProfileID), authz.RoleService)
	s.Contains(s.relationsOf(authz.NamespaceTenancyAccess, path, bystander.ProfileID), authz.RoleMember)

	again, err := business.CleanupReservedRoles(s.SuiteCtx, s.cleanupDeps(revoker, business.ReservedRoleCleanupEnforce))
	s.Require().NoError(err)
	s.Zero(again.Roles)
	s.Zero(again.Accesses)
	s.Len(revoker.subjects, 2, "no session is revoked twice")
}

func (s *BusinessTestSuite) hydraRevoker() *recordingRevoker {
	cfg, ok := s.SuiteSvc.Config().(*config.TenancyConfig)
	s.Require().True(ok)
	return &recordingRevoker{inner: business.NewHydraSessionRevoker(
		hydraadmin.NewManager(s.SuiteCtx, cfg.GetOauth2ServiceAdminURI()), cfg.GetOauth2ServiceAdminURI())}
}

// failingRevoker stands in for an unreachable Hydra admin API.
type failingRevoker struct{}

func (failingRevoker) RevokeSubjectSessions(context.Context, string) error {
	return errors.New("hydra admin unreachable")
}

// seedReservedHolder plants a partition with a role named internal held by
// one access, and the tenancy_access#internal tuple the access sync wrote.
func (s *BusinessTestSuite) seedReservedHolder(prefix string) (string, *models.PartitionRole, *models.Access) {
	partition := s.createTestPartition(s.createTestTenant(prefix).GetID())
	path := partition.TenantID + "/" + partition.GetID()
	role := s.seedPartitionRole(partition, "internal")
	access := s.seedRoleHolder(partition, role)
	s.Require().NoError(s.SuiteSvc.SecurityManager().GetAuthorizer(s.SuiteCtx).WriteTuple(s.SuiteCtx,
		legacyAccessTuple(path, access.ProfileID, role.Name)))
	return path, role, access
}

// Report mode, the default, logs the evidence and changes nothing.
func (s *BusinessTestSuite) TestCleanupReservedRoles_ReportModeChangesNothing() {
	path, role, access := s.seedReservedHolder("RRR")
	revoker := s.hydraRevoker()

	for _, mode := range []string{business.ReservedRoleCleanupReport, ""} {
		result, err := business.CleanupReservedRoles(s.SuiteCtx, s.cleanupDeps(revoker, mode))
		s.Require().NoError(err)
		s.GreaterOrEqual(result.Roles, 1, "mode %q reports the role", mode)
		s.GreaterOrEqual(result.Accesses, 1)
	}

	s.Empty(revoker.subjects, "no session revoked")
	_, err := s.SuiteDeps.PartitionRoleRepo.GetByID(s.SuiteCtx, role.GetID())
	s.Require().NoError(err, "the role stays")
	names, err := s.SuiteDeps.AccessRoleRepo.RoleNamesByAccessIDs(s.SuiteCtx, []string{access.GetID()})
	s.Require().NoError(err)
	s.Equal([]string{"internal"}, names[access.GetID()], "the access role stays")
	s.Contains(s.relationsOf(authz.NamespaceTenancyAccess, path, access.ProfileID), "internal", "the tuple stays")

	// Leave nothing for the other tests' enforce runs.
	_, err = business.CleanupReservedRoles(s.SuiteCtx, s.cleanupDeps(revoker, business.ReservedRoleCleanupEnforce))
	s.Require().NoError(err)
}

// A run whose revocation fails does not fail (setup must not), counts the
// failure and keeps the role live; the next run finishes the work.
func (s *BusinessTestSuite) TestCleanupReservedRoles_InterruptedRunIsFinishedByTheNext() {
	path, role, access := s.seedReservedHolder("RRI")

	first, err := business.CleanupReservedRoles(s.SuiteCtx, s.cleanupDeps(failingRevoker{}, business.ReservedRoleCleanupEnforce))
	s.Require().NoError(err, "a failed revocation never fails the run")
	s.Equal(1, first.Failures)
	_, err = s.SuiteDeps.PartitionRoleRepo.GetByID(s.SuiteCtx, role.GetID())
	s.Require().NoError(err, "the role stays live until its holders are revoked")
	s.NotContains(s.relationsOf(authz.NamespaceTenancyAccess, path, access.ProfileID), "internal")

	revoker := s.hydraRevoker()
	second, err := business.CleanupReservedRoles(s.SuiteCtx, s.cleanupDeps(revoker, business.ReservedRoleCleanupEnforce))
	s.Require().NoError(err)
	s.Equal(1, second.Roles)
	s.Zero(second.Failures)
	s.Equal([]string{access.ProfileID}, revoker.subjects)
	_, err = s.SuiteDeps.PartitionRoleRepo.GetByID(s.SuiteCtx, role.GetID())
	s.Require().Error(err, "retired once its holder is revoked")

	third, err := business.CleanupReservedRoles(s.SuiteCtx, s.cleanupDeps(revoker, business.ReservedRoleCleanupEnforce))
	s.Require().NoError(err)
	s.Zero(third.Roles)
}

// legacyAccessTuple is the tenancy_access#<role> tuple the access sync wrote
// for every held role before it wrote only the roles that class defines.
func legacyAccessTuple(path, profileID, role string) security.RelationTuple {
	return security.RelationTuple{
		Object:   security.ObjectRef{Namespace: authz.NamespaceTenancyAccess, ID: path},
		Relation: role,
		Subject:  security.SubjectRef{Namespace: authz.NamespaceProfile, ID: profileID},
	}
}
