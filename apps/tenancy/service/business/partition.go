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
	"maps"
	"reflect"
	"slices"
	"strings"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/config"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/antinvestor/service-authentication/pkg/partitionpolicy"
	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"google.golang.org/protobuf/types/known/structpb"
	"gorm.io/gorm"
)

type PartitionBusiness interface {
	GetPartition(ctx context.Context, request *tenancyv1.GetPartitionRequest) (*tenancyv1.PartitionObject, error)
	GetPartitionParents(ctx context.Context, request *tenancyv1.GetPartitionParentsRequest) ([]*tenancyv1.PartitionObject, error)
	CreatePartition(
		ctx context.Context,
		request *tenancyv1.CreatePartitionRequest) (*tenancyv1.PartitionObject, error)
	UpdatePartition(
		ctx context.Context,
		request *tenancyv1.UpdatePartitionRequest) (*tenancyv1.PartitionObject, error)
	RemovePartition(ctx context.Context, id string) error
	ListPartition(
		ctx context.Context,
		request *tenancyv1.ListPartitionRequest) ([]*tenancyv1.PartitionObject, error)

	RemovePartitionRole(ctx context.Context, request *tenancyv1.RemovePartitionRoleRequest) error
	UpdatePartitionRole(ctx context.Context, request *tenancyv1.UpdatePartitionRoleRequest) (*tenancyv1.PartitionRoleObject, error)
	ListPartitionRoles(
		ctx context.Context,
		request *tenancyv1.ListPartitionRoleRequest) (*tenancyv1.ListPartitionRoleResponse, error)
	CreatePartitionRole(
		ctx context.Context,
		request *tenancyv1.CreatePartitionRoleRequest) (*tenancyv1.PartitionRoleObject, error)
}

func NewPartitionBusiness(
	cfg config.TenancyConfig,
	eventsMan fevents.Manager,
	tenantRepo repository.TenantRepository,
	partitionRepo repository.PartitionRepository,
	partitionRoleRepo repository.PartitionRoleRepository,
	accessRepo repository.AccessRepository,
	clientRepo repository.ClientRepository,
	serviceAccountRepo repository.ServiceAccountRepository,
) PartitionBusiness {
	return &partitionBusiness{
		cfg:                cfg,
		eventsMan:          eventsMan,
		partitionRepo:      partitionRepo,
		partitionRoleRepo:  partitionRoleRepo,
		tenantRepo:         tenantRepo,
		accessRepo:         accessRepo,
		clientRepo:         clientRepo,
		serviceAccountRepo: serviceAccountRepo,
	}
}

type partitionBusiness struct {
	eventsMan          fevents.Manager
	cfg                config.TenancyConfig
	tenantRepo         repository.TenantRepository
	partitionRepo      repository.PartitionRepository
	partitionRoleRepo  repository.PartitionRoleRepository
	accessRepo         repository.AccessRepository
	clientRepo         repository.ClientRepository
	serviceAccountRepo repository.ServiceAccountRepository
}

func toAPIPartitionRole(partitionModel *models.PartitionRole) *tenancyv1.PartitionRoleObject {
	return partitionModel.ToAPI()
}

func (pb *partitionBusiness) ListPartition(
	ctx context.Context,
	request *tenancyv1.ListPartitionRequest) ([]*tenancyv1.PartitionObject, error) {

	query := pb.buildSearchQuery(request)
	jobResult, err := pb.partitionRepo.Search(ctx, query)
	if err != nil {
		return nil, err
	}

	var responseObjects []*tenancyv1.PartitionObject
	for {
		result, ok := jobResult.ReadResult(ctx)

		if !ok {
			return responseObjects, nil
		}

		if result.IsError() {
			return responseObjects, result.Error()
		}

		for _, partition := range result.Item() {
			responseObjects = append(responseObjects, partition.ToAPI())
		}

	}
}

// buildSearchQuery creates the search query from the request.
func (pb *partitionBusiness) buildSearchQuery(query *tenancyv1.ListPartitionRequest) *data.SearchQuery {
	filterProperties := map[string]any{}

	// Add additional properties from the request
	for _, p := range query.GetProperties() {
		filterProperties[fmt.Sprintf("%s = ? ", p)] = query.GetQuery()
	}

	var limit, offset int
	if cursor := query.GetCursor(); cursor != nil {
		limit = int(cursor.GetLimit())
		if p := cursor.GetPage(); p != "" {
			_, _ = fmt.Sscanf(p, "%d", &offset)
		}
	}

	return data.NewSearchQuery(data.WithSearchLimit(limit),
		data.WithSearchOffset(offset), data.WithSearchFiltersAndByValue(filterProperties))
}

func (pb *partitionBusiness) GetPartition(
	ctx context.Context,
	request *tenancyv1.GetPartitionRequest) (*tenancyv1.PartitionObject, error) {
	claims := security.ClaimsFromContext(ctx)
	if claims == nil {
		return nil, fmt.Errorf("partitions can only be pulled by known entities")
	}

	partition, err := pb.partitionRepo.GetByID(ctx, request.GetId())
	if err != nil {
		return nil, err
	}

	partitionObj := partition.ToAPI()

	subject, _ := claims.GetSubject()
	if strings.EqualFold(subject, "service_matrix") {
		props := partitionObj.GetProperties().AsMap()

		if cs, ok := partition.Properties["client_secret"].(string); ok {
			props["client_secret"] = cs
		}
		props["client_discovery_uri"] = pb.cfg.GetOauth2WellKnownOIDC()

		partitionObj.Properties, _ = structpb.NewStruct(props)
	}

	return partitionObj, nil
}

func (pb *partitionBusiness) GetPartitionParents(ctx context.Context, request *tenancyv1.GetPartitionParentsRequest) ([]*tenancyv1.PartitionObject, error) {

	// Confirm the requested partition is visible under the caller's tenancy
	// scope before traversing. Ancestor partitions carry their own
	// partition_id, so the recursive walk itself has to run on the system
	// path — RLS would otherwise filter out every parent row.
	if _, err := pb.partitionRepo.GetByID(ctx, request.GetId()); err != nil {
		return nil, err
	}

	parentList, err := pb.partitionRepo.GetParents(security.SkipTenancyChecksOnClaims(ctx), request.GetId())
	if err != nil {
		return nil, err
	}

	var parentPartitionList []*tenancyv1.PartitionObject
	for _, parent := range parentList {
		parentObj := parent.ToAPI()
		parentPartitionList = append(parentPartitionList, parentObj)
	}
	return parentPartitionList, nil

}

func (pb *partitionBusiness) CreatePartition(
	ctx context.Context,
	request *tenancyv1.CreatePartitionRequest) (*tenancyv1.PartitionObject, error) {
	tenantID := strings.TrimSpace(request.GetTenantId())
	if tenantID == "" {
		return nil, fmt.Errorf("tenant_id is required")
	}
	if strings.TrimSpace(request.GetName()) == "" {
		return nil, fmt.Errorf("partition name is required")
	}

	reqProperties := MergePartitionProperties(nil, request.GetProperties().AsMap())
	domain, _ := reqProperties["domain"].(string)
	delete(reqProperties, "domain")
	if err := ValidatePartitionProperties(reqProperties, reqProperties); err != nil {
		return nil, err
	}

	tenant, err := pb.tenantRepo.GetByID(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	parentID := strings.TrimSpace(request.GetParentId())
	if parentID != "" {
		// The handler authorised the parent (its partitionAuthorizer refuses a
		// parent outside tenantID) before widening the scope; the tenant
		// match is checked again here for every caller of this method.
		parent, parentErr := pb.partitionRepo.GetByID(ctx, parentID)
		if parentErr != nil {
			return nil, fmt.Errorf("parent partition not found: %w", parentErr)
		}
		if parent.TenantID != tenant.GetID() {
			return nil, fmt.Errorf("parent partition must belong to the same tenant")
		}
	}

	allowAutoAccess := partitionpolicy.AllowAutoAccess(reqProperties, true)
	reqProperties[partitionpolicy.PropertyAllowAutoAccess] = allowAutoAccess
	delete(reqProperties, partitionpolicy.PropertyAllowAutoAccessSetup)

	partition := &models.Partition{
		ParentID:    parentID,
		Name:        request.GetName(),
		Description: request.GetDescription(),
		Domain:      domain,
		Properties:  reqProperties,
	}
	partition.SetAllowAutoAccess(allowAutoAccess)

	partition.GenID(ctx)
	// Tenant + partition are stamped together. Partitions are self-scoped for
	// RLS: partition_id equals the partition's own id so child resources
	// (access, roles, clients, service accounts) can share that key.
	partition.TenantID = tenant.GetID()
	partition.PartitionID = partition.GetID()

	// Creating a partition is an administrative write into the target
	// tenant's scope: the row is stamped with the tenant being extended,
	// not the caller's own tenancy, so the insert must run on the system
	// path. Authorisation is enforced upstream: the handler authorised the
	// caller on the parent or the tenant (Keto) before this runs.
	err = pb.partitionRepo.Create(security.SkipTenancyChecksOnClaims(ctx), partition)
	if err != nil {
		return nil, err
	}

	// Emit authz partition sync: inheritance tuples, and a re-queue of the
	// service-account policies whose tree grants cover the new partition. The
	// partition is already committed, so an emit failure is not returned (a
	// retrying caller would create a duplicate); the periodic repair
	// (/_system/sync/clients) re-syncs every partition and re-applies every
	// policy from the database, so the grants still arrive.
	if emitErr := pb.eventsMan.Emit(ctx, events.EventKeyAuthzPartitionSync, data.JSONMap{
		"id":     partition.GetID(),
		"reason": "partition_created",
	}); emitErr != nil {
		util.Log(ctx).WithError(emitErr).WithField("partition_id", partition.GetID()).
			Error("failed to emit authz partition sync event; grants wait for the periodic repair")
	}

	return partition.ToAPI(), nil
}

func (pb *partitionBusiness) UpdatePartition(
	ctx context.Context,
	request *tenancyv1.UpdatePartitionRequest) (*tenancyv1.PartitionObject, error) {
	partition, err := pb.partitionRepo.GetByID(ctx, request.GetId())
	if err != nil {
		return nil, err
	}
	// Compare-and-set on the caller's view: a version it read earlier that is
	// no longer the stored one is refused before anything is merged. The
	// versioned write below still refuses a change made after this read.
	if expected := request.GetVersion(); expected != 0 && uint(expected) != partition.Version {
		return nil, fmt.Errorf("%w: id=%s version=%d, stored %d",
			repository.ErrUpdateConflict, partition.GetID(), expected, partition.Version)
	}

	before := partitionPropertiesView(partition)
	beforeName, beforeDescription, beforeDomain := partition.Name, partition.Description, partition.Domain

	// Properties merge: keys present are set, a null value removes the key,
	// and keys left out keep their stored value.
	changes := request.GetProperties().AsMap()
	if domain, ok := changes["domain"]; ok {
		if value, isString := domain.(string); isString {
			partition.Domain = value
		}
		delete(changes, "domain")
	}
	for _, key := range []string{partitionpolicy.PropertyAllowAutoAccess, partitionpolicy.PropertyAllowAutoAccessSetup} {
		if _, ok := changes[key]; ok {
			partition.SetAllowAutoAccess(partitionpolicy.AllowAutoAccess(changes, partition.AutoAccessAllowed()))
			delete(changes, key)
		}
	}

	stored := maps.Clone(partition.Properties)
	delete(stored, partitionpolicy.PropertyAllowAutoAccess)
	delete(stored, partitionpolicy.PropertyAllowAutoAccessSetup)
	merged := MergePartitionProperties(stored, changes)
	// Only values that change are checked: a caller re-sending the whole map
	// must not be blocked by a stored value that predates the rules.
	if err = ValidatePartitionProperties(changedPropertyValues(stored, changes), merged); err != nil {
		return nil, err
	}
	merged[partitionpolicy.PropertyAllowAutoAccess] = partition.AutoAccessAllowed()

	if request.GetName() != "" {
		partition.Name = request.GetName()
	}
	if request.GetDescription() != "" {
		partition.Description = request.GetDescription()
	}
	partition.Properties = merged

	err = repository.UpdateVersioned(ctx, pb.partitionRepo, partition, "name", "description", "domain", "allow_auto_access", "properties")
	if err != nil {
		return nil, err
	}

	var changedFields []string
	for field, changed := range map[string]bool{
		"name":        beforeName != partition.Name,
		"description": beforeDescription != partition.Description,
		"domain":      beforeDomain != partition.Domain,
	} {
		if changed {
			changedFields = append(changedFields, field)
		}
	}
	slices.Sort(changedFields)
	changedKeys := ChangedPartitionPropertyKeys(before, partitionPropertiesView(partition))
	pb.emitPartitionUpdated(ctx, partition, changedKeys, changedFields)

	return partition.ToAPI(), nil
}

// changedPropertyValues returns the entries of changes that differ from
// stored (deletions of present keys included).
func changedPropertyValues(stored, changes map[string]any) map[string]any {
	out := make(map[string]any, len(changes))
	for key, value := range changes {
		old, present := stored[key]
		if value == nil && !present {
			continue
		}
		if present && reflect.DeepEqual(old, value) {
			continue
		}
		out[key] = value
	}
	return out
}

// partitionPropertiesView is the property map a partition presents (its
// stored properties with the effective allow_auto_access).
func partitionPropertiesView(partition *models.Partition) map[string]any {
	view := maps.Clone(partition.Properties)
	if view == nil {
		view = map[string]any{}
	}
	delete(view, partitionpolicy.PropertyAllowAutoAccessSetup)
	view[partitionpolicy.PropertyAllowAutoAccess] = partition.AutoAccessAllowed()
	return view
}

// emitPartitionUpdated announces a committed change. The update is already
// stored, so an emit failure is logged, not returned: a retrying caller would
// otherwise fail on its own stale version.
func (pb *partitionBusiness) emitPartitionUpdated(
	ctx context.Context, partition *models.Partition, changedKeys, changedFields []string,
) {
	if len(changedKeys) == 0 && len(changedFields) == 0 {
		return
	}
	if changedKeys == nil {
		changedKeys = []string{}
	}
	if changedFields == nil {
		changedFields = []string{}
	}
	if err := pb.eventsMan.Emit(ctx, events.EventKeyPartitionUpdated, data.JSONMap{
		"partition_id":   partition.GetID(),
		"tenant_id":      partition.TenantID,
		"version":        partition.Version,
		"changed_keys":   changedKeys,
		"changed_fields": changedFields,
	}); err != nil {
		util.Log(ctx).WithError(err).WithField("partition_id", partition.GetID()).
			Error("failed to emit partition updated event")
	}
}

func (pb *partitionBusiness) RemovePartition(ctx context.Context, id string) error {
	// Check for child partitions
	children, err := pb.partitionRepo.GetChildren(ctx, id)
	if err != nil {
		return fmt.Errorf("failed to check child partitions: %w", err)
	}
	if len(children) > 0 {
		return fmt.Errorf("cannot remove partition: %d child partition(s) still exist", len(children))
	}

	// Check for access records
	accessCount, err := pb.accessRepo.CountByPartitionID(ctx, id)
	if err != nil {
		return fmt.Errorf("failed to check access records: %w", err)
	}
	if accessCount > 0 {
		return fmt.Errorf("cannot remove partition: %d access record(s) still exist", accessCount)
	}

	// Check for clients
	clientCount, err := pb.clientRepo.CountByPartitionID(ctx, id)
	if err != nil {
		return fmt.Errorf("failed to check clients: %w", err)
	}
	if clientCount > 0 {
		return fmt.Errorf("cannot remove partition: %d client(s) still exist", clientCount)
	}

	// Check for service accounts
	saCount, err := pb.serviceAccountRepo.CountByPartitionID(ctx, id)
	if err != nil {
		return fmt.Errorf("failed to check service accounts: %w", err)
	}
	if saCount > 0 {
		return fmt.Errorf("cannot remove partition: %d service account(s) still exist", saCount)
	}

	return pb.partitionRepo.Delete(ctx, id)
}

func (pb *partitionBusiness) UpdatePartitionRole(
	ctx context.Context,
	request *tenancyv1.UpdatePartitionRoleRequest,
) (*tenancyv1.PartitionRoleObject, error) {
	role, err := pb.partitionRoleRepo.GetByID(ctx, request.GetId())
	if err != nil {
		return nil, err
	}

	if request.GetName() != "" {
		if authz.IsReservedRoleName(request.GetName()) {
			return nil, reservedRoleName(request.GetName())
		}
		role.Name = request.GetName()
	}

	if request.GetProperties() != nil {
		if role.Properties == nil {
			role.Properties = make(data.JSONMap)
		}
		reqProps := request.GetProperties().AsMap()
		isDefault, ok := reqProps["is_default"].(bool)
		if ok {
			role.IsDefault = isDefault
			delete(reqProps, "is_default")
		}
		maps.Copy(role.Properties, reqProps)
	}

	err = repository.UpdateVersioned(ctx, pb.partitionRoleRepo, role, "name", "is_default", "properties")
	if err != nil {
		return nil, err
	}

	return toAPIPartitionRole(role), nil
}

func (pb *partitionBusiness) ListPartitionRoles(
	ctx context.Context,
	request *tenancyv1.ListPartitionRoleRequest,
) (*tenancyv1.ListPartitionRoleResponse, error) {
	partitionRoleList, err := pb.partitionRoleRepo.GetByPartitionID(ctx, request.GetPartitionId())
	if err != nil {
		return nil, err
	}

	response := make([]*tenancyv1.PartitionRoleObject, 0)

	for _, pat := range partitionRoleList {
		response = append(response, toAPIPartitionRole(pat))
	}

	return &tenancyv1.ListPartitionRoleResponse{
		Data: response,
	}, nil
}

// RemovePartitionRole takes the role away from every access holding it and
// retires it, in one transaction that bumps each holder's roles_version
// first, so a sync already in flight for a holder runs again instead of
// rewriting the role's tuples. Then each holder's tuples for the role are
// deleted and the holder is re-synced.
//
// A role re-created with the same name has a new id, so no old grant carries
// over, but Keto tuples are keyed by role name. A sync that read the old grant
// sees the bump and runs again: it keeps the name's tuples if the holder was
// granted the new role by then, and deletes them if not. The tuple delete
// queued here can land after such a new grant; it syncs the holder once it has
// deleted, which writes the tuples again.
func (pb *partitionBusiness) RemovePartitionRole(
	ctx context.Context,
	request *tenancyv1.RemovePartitionRoleRequest,
) error {
	roles, err := pb.partitionRoleRepo.GetRolesByID(ctx, request.GetId())
	if err != nil {
		return err
	}
	if len(roles) == 0 {
		return fmt.Errorf("partition role %q: %w", request.GetId(), gorm.ErrRecordNotFound)
	}
	holders, err := pb.partitionRoleRepo.RetireGrants(ctx, request.GetId(), true)
	if err != nil {
		return err
	}
	if pb.eventsMan == nil {
		return nil
	}
	for _, holder := range holders {
		path := fmt.Sprintf("%s/%s", holder.TenantID, holder.PartitionID)
		// With no namespaces BuildRoleTuples yields only the tenancy_access
		// tuple, and only for a role that class defines (owner, admin,
		// moderator, member, service). A role only service namespaces bind
		// (reviewer, say) yields nothing here: the access sync deletes its
		// namespace tuples.
		if tuples := authz.BuildRoleTuples(path, holder.ProfileID, roles[0].Name, nil); len(tuples) > 0 {
			if emitErr := pb.eventsMan.Emit(ctx, events.EventKeyAuthzTupleDelete,
				events.DeleteAndResyncPayload(holder, tuples)); emitErr != nil {
				util.Log(ctx).WithError(emitErr).WithField("access_id", holder.GetID()).Warn("failed to emit removed role tuple delete")
			}
		}
		if emitErr := pb.eventsMan.Emit(ctx, events.EventKeyAuthzAccessSync, data.JSONMap{"id": holder.GetID()}); emitErr != nil {
			util.Log(ctx).WithError(emitErr).WithField("access_id", holder.GetID()).Warn("failed to emit access authz sync")
		}
	}
	return nil
}

func (pb *partitionBusiness) CreatePartitionRole(
	ctx context.Context,
	request *tenancyv1.CreatePartitionRoleRequest) (
	*tenancyv1.PartitionRoleObject, error) {
	partition, err := pb.partitionRepo.GetByID(ctx, request.GetPartitionId())
	if err != nil {
		return nil, err
	}

	if authz.IsReservedRoleName(request.GetName()) {
		return nil, reservedRoleName(request.GetName())
	}

	jsonMap := request.GetProperties().AsMap()

	isDefault, _ := jsonMap["is_default"].(bool)
	delete(jsonMap, "is_default")

	partitionRole := &models.PartitionRole{
		Name:       request.GetName(),
		IsDefault:  isDefault,
		Properties: jsonMap,
		BaseModel: data.BaseModel{
			PartitionID: partition.GetID(),
			TenantID:    partition.TenantID,
		},
	}

	// A role the partition already has is returned as it is.
	partitionRole, err = pb.partitionRoleRepo.CreateOrGet(ctx, partitionRole)
	if err != nil {
		return nil, err
	}

	return toAPIPartitionRole(partitionRole), nil
}

func ReQueuePartitionsForAuthorizationSync(ctx context.Context, partitionRepo repository.PartitionRepository, eventsMan fevents.Manager, query *data.SearchQuery) error {

	jobResult, err := partitionRepo.Search(ctx, query)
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

		for _, partition := range result.Item() {
			if err = eventsMan.Emit(ctx, events.EventKeyAuthzPartitionSync, data.JSONMap{
				"id":     partition.GetID(),
				"reason": "periodic_repair",
			}); err != nil {
				return err
			}
		}
	}
}

// reservedRoleName refuses a partition role named after a platform role
// (authz.IsReservedRoleName).
func reservedRoleName(name string) error {
	return connect.NewError(connect.CodeInvalidArgument, fmt.Sprintf("role name %q is reserved for the platform", name))
}
