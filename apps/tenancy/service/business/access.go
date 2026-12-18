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

package business

import (
	"context"
	"fmt"
	"slices"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3"
	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"gorm.io/gorm"
)

type AccessBusiness interface {
	GetAccess(ctx context.Context, request *tenancyv1.GetAccessRequest) (*tenancyv1.AccessObject, error)
	ListAccess(ctx context.Context, request *tenancyv1.ListAccessRequest) ([]*tenancyv1.AccessObject, error)
	RemoveAccess(ctx context.Context, request *tenancyv1.RemoveAccessRequest) error
	CreateAccess(ctx context.Context, request *tenancyv1.CreateAccessRequest) (*tenancyv1.AccessObject, error)
	// EnsureAccess returns the profile's access to the partition, creating the
	// record (without default roles or tuples) when there is none.
	EnsureAccess(ctx context.Context, partition *models.Partition, profileID string) (*models.Access, bool, error)

	RemoveAccessRole(ctx context.Context, request *tenancyv1.RemoveAccessRoleRequest) error
	// The Guarded variants run guard inside the role write (see
	// repository.RoleGuard); the plain ones pass none.
	CreateAccessRoleGuarded(ctx context.Context, request *tenancyv1.CreateAccessRoleRequest, guard repository.RoleGuard) (*tenancyv1.AccessRoleObject, error)
	RemoveAccessRoleGuarded(ctx context.Context, request *tenancyv1.RemoveAccessRoleRequest, guard repository.RoleGuard) error
	RemoveAccessGuarded(ctx context.Context, request *tenancyv1.RemoveAccessRequest, guard repository.RoleGuard) error
	ListAccessRoles(
		ctx context.Context,
		request *tenancyv1.ListAccessRoleRequest) (*tenancyv1.ListAccessRoleResponse, error)
	CreateAccessRole(
		ctx context.Context,
		request *tenancyv1.CreateAccessRoleRequest) (*tenancyv1.AccessRoleObject, error)
}

func NewAccessBusiness(
	service *frame.Service,
	eventsMan fevents.Manager,
	accessRepo repository.AccessRepository,
	accessRoleRepo repository.AccessRoleRepository,
	partitionRepo repository.PartitionRepository,
	partitionRoleRepo repository.PartitionRoleRepository,
	serviceNamespaceRepo repository.ServiceNamespaceRepository,
) AccessBusiness {
	return &accessBusiness{
		service:              service,
		eventsMan:            eventsMan,
		accessRepo:           accessRepo,
		accessRoleRepo:       accessRoleRepo,
		partitionRepo:        partitionRepo,
		partitionRoleRepo:    partitionRoleRepo,
		serviceNamespaceRepo: serviceNamespaceRepo,
	}
}

type accessBusiness struct {
	service              *frame.Service
	eventsMan            fevents.Manager
	accessRepo           repository.AccessRepository
	accessRoleRepo       repository.AccessRoleRepository
	partitionRepo        repository.PartitionRepository
	partitionRoleRepo    repository.PartitionRoleRepository
	serviceNamespaceRepo repository.ServiceNamespaceRepository
}

// registeredNamespaces fetches all registered service namespace records.
// Returns nil on error so callers fall back gracefully.
func (ab *accessBusiness) registeredNamespaces(ctx context.Context) []*models.ServiceNamespace {
	if ab.serviceNamespaceRepo == nil {
		return nil
	}
	ns, err := ab.serviceNamespaceRepo.ListAll(ctx)
	if err != nil {
		return nil
	}
	return ns
}

func (ab *accessBusiness) GetAccess(
	ctx context.Context,
	request *tenancyv1.GetAccessRequest) (*tenancyv1.AccessObject, error) {
	var err error
	var access *models.Access

	if request.GetAccessId() != "" {
		access, err = ab.accessRepo.GetByID(ctx, request.GetAccessId())
		if err != nil {
			return nil, err
		}

		partition, partitionErr := ab.partitionRepo.GetByID(ctx, access.PartitionID)
		if partitionErr != nil {
			return nil, partitionErr
		}

		return ab.accessWithRoles(ctx, access, partition.ToAPI())
	}

	partitionID := request.GetPartitionId()
	if partitionID == "" {
		return nil, fmt.Errorf("access_id or partition_id is required")
	}
	partition, err := ab.partitionRepo.GetByID(ctx, partitionID)
	if err != nil {
		return nil, err
	}

	access, err = ab.accessRepo.GetByPartitionAndProfile(ctx, partition.GetID(), request.GetProfileId())
	if err != nil {
		return nil, err
	}

	return ab.accessWithRoles(ctx, access, partition.ToAPI())
}

func (ab *accessBusiness) accessWithRoles(
	ctx context.Context, access *models.Access, partition *tenancyv1.PartitionObject,
) (*tenancyv1.AccessObject, error) {
	obj, err := access.ToAPI(partition)
	if err != nil {
		return nil, err
	}
	roles, err := ab.accessRoleRepo.RoleNamesByAccessIDs(ctx, []string{access.GetID()})
	if err != nil {
		return nil, fmt.Errorf("load access roles: %w", err)
	}
	obj.SetRoles(roles[access.GetID()])
	return obj, nil
}

func (ab *accessBusiness) ListAccess(
	ctx context.Context,
	request *tenancyv1.ListAccessRequest,
) ([]*tenancyv1.AccessObject, error) {
	var accesses []*models.Access
	var err error

	if request.GetPartitionId() != "" {
		accesses, err = ab.accessRepo.ListByPartition(ctx, request.GetPartitionId())
	} else if request.GetProfileId() != "" {
		accesses, err = ab.accessRepo.ListByProfileID(ctx, request.GetProfileId())
	} else {
		return nil, fmt.Errorf("partition_id or profile_id is required")
	}
	if err != nil {
		return nil, err
	}

	accessIDs := make([]string, 0, len(accesses))
	for _, access := range accesses {
		accessIDs = append(accessIDs, access.GetID())
	}
	roles, err := ab.accessRoleRepo.RoleNamesByAccessIDs(ctx, accessIDs)
	if err != nil {
		return nil, fmt.Errorf("load access roles: %w", err)
	}

	partitions := map[string]*tenancyv1.PartitionObject{}
	result := make([]*tenancyv1.AccessObject, 0, len(accesses))
	for _, access := range accesses {
		partitionObj, seen := partitions[access.PartitionID]
		if !seen {
			partition, partitionErr := ab.partitionRepo.GetByID(ctx, access.PartitionID)
			if partitionErr == nil {
				partitionObj = partition.ToAPI()
			}
			partitions[access.PartitionID] = partitionObj
		}
		if partitionObj == nil {
			continue
		}
		obj, apiErr := access.ToAPI(partitionObj)
		if apiErr != nil {
			continue
		}
		obj.SetRoles(roles[access.GetID()])
		result = append(result, obj)
	}

	return result, nil
}

func (ab *accessBusiness) RemoveAccess(
	ctx context.Context,
	request *tenancyv1.RemoveAccessRequest) error {
	return ab.RemoveAccessGuarded(ctx, request, nil)
}

// RemoveAccessGuarded retires the access and its role rows in one role write
// and deletes every tuple they implied, built from the roles held at that
// moment: member, the root service tuple, and each role's tuples.
func (ab *accessBusiness) RemoveAccessGuarded(
	ctx context.Context,
	request *tenancyv1.RemoveAccessRequest,
	guard repository.RoleGuard) error {
	access, err := ab.accessRepo.GetByID(ctx, request.GetId())
	if err != nil {
		return err
	}
	held, err := ab.accessRoleRepo.RemoveAccess(ctx, access, guard)
	if err != nil {
		return err
	}

	if ab.eventsMan != nil {
		tenancyPath := fmt.Sprintf("%s/%s", access.TenantID, access.PartitionID)
		tuples := []security.RelationTuple{authz.BuildAccessTuple(tenancyPath, access.ProfileID)}
		if authz.IsRootPartition(access.PartitionID) {
			tuples = append(tuples, authz.BuildServiceAccessTuple(tenancyPath, access.ProfileID))
		}
		namespaces := ab.registeredNamespaces(ctx)
		for _, role := range held {
			tuples = append(tuples, authz.BuildRoleTuples(tenancyPath, access.ProfileID, role, namespaces)...)
		}
		if emitErr := ab.eventsMan.Emit(ctx, events.EventKeyAuthzTupleDelete,
			events.DeleteAndResyncPayload(access, tuples)); emitErr != nil {
			util.Log(ctx).WithError(emitErr).Warn("failed to emit authorization tuple delete event")
		}
	}
	return nil
}

func (ab *accessBusiness) CreateAccess(
	ctx context.Context,
	request *tenancyv1.CreateAccessRequest) (*tenancyv1.AccessObject, error) {
	logger := ab.service.Log(ctx)

	logger.Debug("creating access record")

	partitionID := ""
	profileID := ""
	if request != nil {
		partitionID = request.GetPartitionId()
		profileID = request.GetProfileId()
	}
	if partitionID == "" {
		return nil, fmt.Errorf("partition_id is required")
	}
	if profileID == "" {
		return nil, fmt.Errorf("profile_id is required")
	}

	partition, err := ab.partitionRepo.GetByID(ctx, partitionID)
	if err != nil {
		return nil, err
	}
	// Access records must carry a complete tenancy pair derived from the partition.
	if partition.TenantID == "" || partition.GetID() == "" {
		return nil, fmt.Errorf("partition has incomplete tenancy context")
	}

	access, created, err := ab.EnsureAccess(ctx, partition, profileID)
	if err != nil {
		return nil, err
	}
	if !created {
		return access.ToAPI(partition.ToAPI())
	}

	// Emit event to write tenancy_access#member tuple asynchronously.
	// Path is always tenant_id/partition_id as a pair.
	tenancyPath := fmt.Sprintf("%s/%s", partition.TenantID, partition.GetID())
	if ab.eventsMan != nil {
		accessTuple := authz.BuildAccessTuple(tenancyPath, profileID)
		payload := events.TuplesToPayload([]security.RelationTuple{accessTuple})
		if emitErr := ab.eventsMan.Emit(ctx, events.EventKeyAuthzTupleWrite, payload); emitErr != nil {
			util.Log(ctx).WithError(emitErr).Warn("failed to emit tenancy_access tuple write event")
		}
	}

	// Auto-assign default partition roles
	defaultRoles, defaultErr := ab.partitionRoleRepo.GetDefaultByPartitionID(ctx, partition.GetID())
	if defaultErr != nil {
		logger.WithError(defaultErr).Warn("failed to query default partition roles")
	}
	if len(defaultRoles) > 0 {
		for _, role := range defaultRoles {
			if _, _, addErr := ab.accessRoleRepo.AddRole(ctx, access, role.GetID(), role.Name, nil); addErr != nil {
				logger.WithError(addErr).Warn("failed to create default access role")
				continue
			}
			if ab.eventsMan != nil {
				tuples := authz.BuildRoleTuples(tenancyPath, profileID, role.Name, ab.registeredNamespaces(ctx))
				payload := events.TuplesToPayload(tuples)
				if emitErr := ab.eventsMan.Emit(ctx, events.EventKeyAuthzTupleWrite, payload); emitErr != nil {
					logger.WithError(emitErr).Warn("failed to emit default role tuple write")
				}
			}
		}
	}

	logger.WithField("access_id", access.GetID()).Debug("access created")
	partitionObject := partition.ToAPI()

	return access.ToAPI(partitionObject)
}

func (ab *accessBusiness) EnsureAccess(
	ctx context.Context, partition *models.Partition, profileID string,
) (*models.Access, bool, error) {
	access, err := ab.accessRepo.GetByPartitionAndProfile(ctx, partition.GetID(), profileID)
	if err == nil {
		return access, false, nil
	}
	if !data.ErrorIsNoRows(err) {
		return nil, false, err
	}
	access = &models.Access{
		ProfileID: profileID,
		BaseModel: data.BaseModel{
			TenantID:    partition.TenantID,
			PartitionID: partition.GetID(),
		},
	}
	if err = ab.accessRepo.Create(ctx, access); err != nil {
		return nil, false, err
	}
	return access, true, nil
}

func (ab *accessBusiness) ListAccessRoles(
	ctx context.Context,
	request *tenancyv1.ListAccessRoleRequest) (*tenancyv1.ListAccessRoleResponse, error) {
	accessRoleList, err := ab.accessRoleRepo.GetByAccessID(ctx, request.GetAccessId())
	if err != nil {
		return nil, err
	}

	parititionRoleIDs := make([]string, 0)

	for _, accessR := range accessRoleList {
		parititionRoleIDs = append(parititionRoleIDs, accessR.PartitionRoleID)
	}

	partitionRoles, err := ab.partitionRoleRepo.GetRolesByID(ctx, parititionRoleIDs...)
	if err != nil {
		return nil, err
	}

	partitionRoleIDMap := make(map[string]*tenancyv1.PartitionRoleObject)
	for _, partitionRole := range partitionRoles {
		partitionRoleIDMap[partitionRole.ID] = toAPIPartitionRole(partitionRole)
	}

	response := make([]*tenancyv1.AccessRoleObject, 0)

	for _, acc := range accessRoleList {
		response = append(response, acc.ToAPI(partitionRoleIDMap[acc.PartitionRoleID]))
	}

	return &tenancyv1.ListAccessRoleResponse{
		Data: response,
	}, nil
}

func (ab *accessBusiness) RemoveAccessRole(
	ctx context.Context,
	request *tenancyv1.RemoveAccessRoleRequest) error {
	return ab.RemoveAccessRoleGuarded(ctx, request, nil)
}

// RemoveAccessRoleGuarded retires one role row in a role write, then deletes
// the role's tuples; the root service tuple goes only when no owner or admin
// role is left.
func (ab *accessBusiness) RemoveAccessRoleGuarded(
	ctx context.Context,
	request *tenancyv1.RemoveAccessRoleRequest,
	guard repository.RoleGuard) error {
	accessRole, err := ab.accessRoleRepo.GetByID(ctx, request.GetId())
	if err != nil {
		return err
	}
	access, err := ab.accessRepo.GetByID(ctx, accessRole.AccessID)
	if err != nil {
		return err
	}
	removed, kept, err := ab.accessRoleRepo.RemoveRole(ctx, access, accessRole.GetID(), guard)
	if err != nil {
		return err
	}
	// A row whose partition role was deleted has no tuples of its own, and
	// the same role may still be held through another row (an old
	// duplicate), when its tuples stay.
	if ab.eventsMan == nil || removed == "" || slices.Contains(kept, removed) {
		return nil
	}
	tuples := RemovedRoleTuples(access, []string{removed}, kept, ab.registeredNamespaces(ctx))
	if emitErr := ab.eventsMan.Emit(ctx, events.EventKeyAuthzTupleDelete,
		events.DeleteAndResyncPayload(access, tuples)); emitErr != nil {
		util.Log(ctx).WithError(emitErr).Warn("failed to emit authorization tuple delete event")
	}
	return nil
}

func (ab *accessBusiness) CreateAccessRole(
	ctx context.Context,
	request *tenancyv1.CreateAccessRoleRequest) (*tenancyv1.AccessRoleObject, error) {
	return ab.CreateAccessRoleGuarded(ctx, request, nil)
}

// CreateAccessRoleGuarded adds the role in a role write (returning the live
// row when the access already holds it) and writes its tuples.
func (ab *accessBusiness) CreateAccessRoleGuarded(
	ctx context.Context,
	request *tenancyv1.CreateAccessRoleRequest,
	guard repository.RoleGuard) (*tenancyv1.AccessRoleObject, error) {
	access, err := ab.accessRepo.GetByID(ctx, request.GetAccessId())
	if err != nil {
		return nil, err
	}

	partitionRoles, err := ab.partitionRoleRepo.GetRolesByID(ctx, request.GetPartitionRoleId())
	if err != nil {
		return nil, err
	}
	if len(partitionRoles) == 0 {
		return nil, fmt.Errorf("partition role %q: %w", request.GetPartitionRoleId(), gorm.ErrRecordNotFound)
	}
	if partitionRoles[0].PartitionID != access.PartitionID {
		return nil, fmt.Errorf("partition role %q does not belong to the access's partition", request.GetPartitionRoleId())
	}

	accessRole, _, err := ab.accessRoleRepo.AddRole(ctx, access, partitionRoles[0].GetID(), partitionRoles[0].Name, guard)
	if err != nil {
		return nil, err
	}

	// Emit event to write Keto tuples asynchronously.
	// Tuples are written to both service_tenancy and tenancy_access.
	// OPL role-inheritance tuples (written during partition sync) propagate
	// the role from tenancy_access to registered namespaces that support it.
	if ab.eventsMan != nil {
		roleName := partitionRoles[0].Name
		tenancyPath := fmt.Sprintf("%s/%s", access.TenantID, access.PartitionID)
		tuples := authz.BuildRoleTuples(tenancyPath, access.ProfileID, roleName, ab.registeredNamespaces(ctx))

		// Root partition owner/admin users receive the "internal" JWT role
		// at login. Frame's TenancyAccessChecker checks the "service"
		// relation for internal callers, so they need this tuple.
		if authz.IsRootPartition(access.PartitionID) &&
			(roleName == authz.RoleOwner || roleName == authz.RoleAdmin) {
			tuples = append(tuples, authz.BuildServiceAccessTuple(tenancyPath, access.ProfileID))
		}

		payload := events.TuplesToPayload(tuples)
		if emitErr := ab.eventsMan.Emit(ctx, events.EventKeyAuthzTupleWrite, payload); emitErr != nil {
			util.Log(ctx).WithError(emitErr).Warn("failed to emit authorization tuple write event")
		}
	}

	partitionRoleObj := toAPIPartitionRole(partitionRoles[0])
	return accessRole.ToAPI(partitionRoleObj), nil
}

// ReQueueAccessesForSync re-queues all access records for authorization tuple sync.
// This ensures that access records created outside the normal RPC flow (e.g. via
// SQL migrations) get their tenancy_access tuples written to Keto.
func ReQueueAccessesForSync(ctx context.Context, accessRepo repository.AccessRepository, eventsMan fevents.Manager, query *data.SearchQuery) error {
	jobResult, err := accessRepo.Search(ctx, query)
	if err != nil {
		return err
	}

	for {
		result, ok := jobResult.ReadResult(ctx)
		if !ok {
			return nil
		}
		if result.IsError() {
			return result.Error()
		}
		for _, access := range result.Item() {
			if emitErr := eventsMan.Emit(ctx, events.EventKeyAuthzAccessSync, data.JSONMap{"id": access.GetID()}); emitErr != nil {
				util.Log(ctx).WithError(emitErr).WithField("access_id", access.GetID()).
					Warn("failed to emit access authz sync event")
			}
		}
	}
}
