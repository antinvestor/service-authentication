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
	"errors"
	"fmt"
	"slices"
	"strings"

	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/common/audit"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"google.golang.org/protobuf/types/known/structpb"
)

// InviteProfileSource is the "src" property of a profile created by an invite.
// First sign-in creates profiles with "direct"; the person invited signs in to
// the same profile because it holds the contact.
const InviteProfileSource = "invite"

// ProfileInviter resolves a contact to its profile, creating a person profile
// for a contact no profile holds.
type ProfileInviter interface {
	ProfileContactLookup
	CreatePersonWithContact(ctx context.Context, contact string, properties map[string]any) (string, error)
}

type profileServiceInviter struct {
	ProfileContactLookup
	cli profilev1connect.ProfileServiceClient
}

// NewProfileServiceInviter adapts the profile service client; nil yields nil.
func NewProfileServiceInviter(cli profilev1connect.ProfileServiceClient) ProfileInviter {
	if cli == nil {
		return nil
	}
	return &profileServiceInviter{ProfileContactLookup: NewProfileServiceContactLookup(cli), cli: cli}
}

func (p *profileServiceInviter) CreatePersonWithContact(
	ctx context.Context, contact string, properties map[string]any,
) (string, error) {
	props, err := structpb.NewStruct(properties)
	if err != nil {
		return "", fmt.Errorf("profile properties: %w", err)
	}
	resp, err := p.cli.Create(ctx, &profilev1.CreateRequest{
		Type:       profilev1.ProfileType_PERSON,
		Contact:    contact,
		Properties: props,
	})
	if err != nil {
		// The error text may echo the contact; report only the code.
		return "", fmt.Errorf("create profile: %s", connect.CodeOf(err))
	}
	id := resp.GetData().GetId()
	if id == "" {
		return "", errors.New("create profile: no profile id returned")
	}
	return id, nil
}

// MemberAuthority is what the caller may do beyond managing members of the
// partition, decided by the handler from verified claims and Keto.
type MemberAuthority struct {
	// ManagesOwners: the caller owns the partition (directly or through an
	// ancestor) or is a platform operator, so may grant or revoke owner.
	ManagesOwners bool
}

// MemberBusiness manages a partition's members and their roles. Every change
// to the owner role is guarded: only owners and platform operators make it,
// and a partition always keeps at least one owner.
type MemberBusiness interface {
	InviteMember(ctx context.Context, req *tenancyv1.InviteMemberRequest, authority MemberAuthority) (*tenancyv1.InviteMemberResponse, error)
	SetAccessRoles(ctx context.Context, req *tenancyv1.SetAccessRolesRequest, authority MemberAuthority) (*tenancyv1.AccessObject, error)
	CreateAccessRole(ctx context.Context, req *tenancyv1.CreateAccessRoleRequest, authority MemberAuthority) (*tenancyv1.AccessRoleObject, error)
	RemoveAccessRole(ctx context.Context, req *tenancyv1.RemoveAccessRoleRequest, authority MemberAuthority) error
	RemoveAccess(ctx context.Context, req *tenancyv1.RemoveAccessRequest, authority MemberAuthority) error
}

// MemberDeps bundles what NewMemberBusiness needs.
type MemberDeps struct {
	EventsManager        fevents.Manager
	Access               AccessBusiness
	AccessRepo           repository.AccessRepository
	AccessRoleRepo       repository.AccessRoleRepository
	PartitionRepo        repository.PartitionRepository
	PartitionRoleRepo    repository.PartitionRoleRepository
	ServiceNamespaceRepo repository.ServiceNamespaceRepository
	// Profiles resolves and creates invited profiles; nil refuses invites.
	Profiles ProfileInviter
}

func NewMemberBusiness(deps MemberDeps) MemberBusiness {
	return &memberBusiness{deps: deps}
}

type memberBusiness struct {
	deps MemberDeps
}

func (mb *memberBusiness) InviteMember(
	ctx context.Context, req *tenancyv1.InviteMemberRequest, authority MemberAuthority,
) (*tenancyv1.InviteMemberResponse, error) {
	contact := strings.TrimSpace(req.GetContact())
	if contact == "" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "contact is required")
	}
	desired, err := mb.validRoles(ctx, req.GetRoles())
	if err != nil {
		return nil, err
	}
	if mb.deps.Profiles == nil {
		return nil, connect.NewError(connect.CodeUnavailable, "profile service is not configured")
	}
	partition, err := mb.deps.PartitionRepo.GetByID(ctx, req.GetPartitionId())
	if err != nil {
		return nil, err
	}
	if slices.Contains(desired, authz.RoleOwner) && !authority.ManagesOwners {
		return nil, ownerDenied()
	}

	profileID, profileCreated, err := mb.resolveProfile(ctx, contact)
	if err != nil {
		return nil, err
	}
	audit.WithTarget(ctx, profileID)

	access, accessCreated, err := mb.deps.Access.EnsureAccess(ctx, partition, profileID)
	if err != nil {
		return nil, err
	}
	audit.WithResource(ctx, "access", access.GetID())
	updated, err := mb.replaceRoles(ctx, access, partition, desired, authority)
	if err != nil {
		return nil, err
	}

	util.Log(ctx).WithFields(map[string]any{
		"partition_id":    partition.GetID(),
		"access_id":       access.GetID(),
		"profile_id":      profileID,
		"profile_created": profileCreated,
		"access_created":  accessCreated,
	}).Info("member invited")

	return &tenancyv1.InviteMemberResponse{
		Access:         updated,
		ProfileCreated: profileCreated,
		AccessCreated:  accessCreated,
	}, nil
}

func (mb *memberBusiness) SetAccessRoles(
	ctx context.Context, req *tenancyv1.SetAccessRolesRequest, authority MemberAuthority,
) (*tenancyv1.AccessObject, error) {
	desired, err := mb.validRoles(ctx, req.GetRoles())
	if err != nil {
		return nil, err
	}
	access, err := mb.deps.AccessRepo.GetByID(ctx, req.GetAccessId())
	if err != nil {
		return nil, err
	}
	partition, err := mb.deps.PartitionRepo.GetByID(ctx, access.PartitionID)
	if err != nil {
		return nil, err
	}
	audit.WithTarget(ctx, access.ProfileID)
	audit.WithResource(ctx, "access", access.GetID())
	return mb.replaceRoles(ctx, access, partition, desired, authority)
}

func (mb *memberBusiness) CreateAccessRole(
	ctx context.Context, req *tenancyv1.CreateAccessRoleRequest, authority MemberAuthority,
) (*tenancyv1.AccessRoleObject, error) {
	roles, err := mb.deps.PartitionRoleRepo.GetRolesByID(ctx, req.GetPartitionRoleId())
	if err != nil {
		return nil, err
	}
	if len(roles) == 1 && roles[0].Name == authz.RoleOwner && !authority.ManagesOwners {
		return nil, ownerDenied()
	}
	if access, accessErr := mb.deps.AccessRepo.GetByID(ctx, req.GetAccessId()); accessErr == nil {
		audit.WithTarget(ctx, access.ProfileID)
	}
	return mb.deps.Access.CreateAccessRole(ctx, req)
}

func (mb *memberBusiness) RemoveAccessRole(
	ctx context.Context, req *tenancyv1.RemoveAccessRoleRequest, authority MemberAuthority,
) error {
	accessRole, err := mb.deps.AccessRoleRepo.GetByID(ctx, req.GetId())
	if err != nil {
		return err
	}
	access, err := mb.deps.AccessRepo.GetByID(ctx, accessRole.AccessID)
	if err != nil {
		return err
	}
	audit.WithTarget(ctx, access.ProfileID)
	roles, err := mb.deps.PartitionRoleRepo.GetRolesByID(ctx, accessRole.PartitionRoleID)
	if err != nil {
		return err
	}
	if len(roles) != 1 || roles[0].Name != authz.RoleOwner {
		return mb.deps.Access.RemoveAccessRole(ctx, req)
	}
	if err = mb.retireOwnerRoles(ctx, access, []string{accessRole.GetID()}, authority); err != nil {
		return err
	}
	return mb.deleteOwnerTuples(ctx, access)
}

func (mb *memberBusiness) RemoveAccess(
	ctx context.Context, req *tenancyv1.RemoveAccessRequest, authority MemberAuthority,
) error {
	access, err := mb.deps.AccessRepo.GetByID(ctx, req.GetId())
	if err != nil {
		return err
	}
	audit.WithTarget(ctx, access.ProfileID)
	ownerRoleIDs, err := mb.ownerAccessRoleIDs(ctx, access)
	if err != nil {
		return err
	}
	if len(ownerRoleIDs) > 0 {
		// The owner role goes first, under the last-owner guard; the rest of
		// the access is then removed as usual.
		if err = mb.retireOwnerRoles(ctx, access, ownerRoleIDs, authority); err != nil {
			return err
		}
		if err = mb.deleteOwnerTuples(ctx, access); err != nil {
			return err
		}
	}
	return mb.deps.Access.RemoveAccess(ctx, req)
}

// maxOwnerRetireAttempts bounds the retries when concurrent owner changes
// keep moving the partition's owners version.
const maxOwnerRetireAttempts = 5

// retireOwnerRoles takes the owner role (the given access-role rows) from
// access. The caller must manage owners, and another owner must remain. The
// check and the delete are made safe against concurrent owner changes by a
// conditional bump of the partition's owners version: read the version, check
// another owner remains, then delete only if the version is unchanged. A
// concurrent change that won moves the version, so this one re-reads and
// re-checks.
func (mb *memberBusiness) retireOwnerRoles(
	ctx context.Context, access *models.Access, accessRoleIDs []string, authority MemberAuthority,
) error {
	if !authority.ManagesOwners {
		return ownerDenied()
	}
	for range maxOwnerRetireAttempts {
		partition, err := mb.deps.PartitionRepo.GetByID(ctx, access.PartitionID)
		if err != nil {
			return err
		}
		others, err := mb.deps.AccessRoleRepo.CountAccessesWithRole(ctx, access.PartitionID, authz.RoleOwner, access.GetID())
		if err != nil {
			return fmt.Errorf("count partition owners: %w", err)
		}
		if others == 0 {
			return lastOwner()
		}
		retired, err := mb.deps.AccessRoleRepo.RetireOwnerRoles(ctx, access.PartitionID, partition.OwnersVersion, accessRoleIDs)
		if err != nil {
			return fmt.Errorf("retire owner role: %w", err)
		}
		if retired {
			return nil
		}
	}
	return connect.NewError(connect.CodeAborted, "the partition's owners changed concurrently; retry")
}

func (mb *memberBusiness) ownerAccessRoleIDs(ctx context.Context, access *models.Access) ([]string, error) {
	accessRoles, err := mb.deps.AccessRoleRepo.GetByAccessID(ctx, access.GetID())
	if err != nil {
		return nil, fmt.Errorf("load access roles: %w", err)
	}
	roleIDs := make([]string, 0, len(accessRoles))
	for _, accessRole := range accessRoles {
		roleIDs = append(roleIDs, accessRole.PartitionRoleID)
	}
	roles, err := mb.deps.PartitionRoleRepo.GetRolesByID(ctx, roleIDs...)
	if err != nil {
		return nil, fmt.Errorf("load partition roles: %w", err)
	}
	owner := map[string]bool{}
	for _, role := range roles {
		owner[role.GetID()] = role.Name == authz.RoleOwner
	}
	var ids []string
	for _, accessRole := range accessRoles {
		if owner[accessRole.PartitionRoleID] {
			ids = append(ids, accessRole.GetID())
		}
	}
	return ids, nil
}

// deleteOwnerTuples removes the owner role's Keto tuples from access, keeping
// what its remaining roles need.
func (mb *memberBusiness) deleteOwnerTuples(ctx context.Context, access *models.Access) error {
	if mb.deps.EventsManager == nil {
		return nil
	}
	kept, err := mb.deps.AccessRoleRepo.RoleNamesByAccessIDs(ctx, []string{access.GetID()})
	if err != nil {
		return fmt.Errorf("load remaining access roles: %w", err)
	}
	namespaces, err := mb.deps.ServiceNamespaceRepo.ListAll(ctx)
	if err != nil {
		return fmt.Errorf("list service namespaces: %w", err)
	}
	tuples := RemovedRoleTuples(access, []string{authz.RoleOwner}, kept[access.GetID()], namespaces)
	if emitErr := mb.deps.EventsManager.Emit(ctx, events.EventKeyAuthzTupleDelete, events.TuplesToPayload(tuples)); emitErr != nil {
		util.Log(ctx).WithError(emitErr).WithField("access_id", access.GetID()).Warn("failed to emit owner tuple delete")
	}
	return nil
}

func lastOwner() error {
	return connect.NewError(connect.CodeFailedPrecondition, "a partition must keep at least one owner")
}

func ownerDenied() error {
	return connect.NewError(connect.CodePermissionDenied,
		"only an owner of the partition or a platform operator may grant or revoke the owner role")
}

func (mb *memberBusiness) resolveProfile(ctx context.Context, contact string) (string, bool, error) {
	profileID, err := mb.deps.Profiles.ProfileIDByContact(ctx, contact)
	if err == nil {
		return profileID, false, nil
	}
	if !errors.Is(err, ErrProfileNotFound) {
		return "", false, connect.NewError(connect.CodeUnavailable, "contact lookup failed").WithCause(err)
	}
	profileID, err = mb.deps.Profiles.CreatePersonWithContact(ctx, contact, map[string]any{"src": InviteProfileSource})
	if err != nil {
		return "", false, connect.NewError(connect.CodeUnavailable, "profile creation failed").WithCause(err)
	}
	return profileID, true, nil
}

// validRoles normalises the requested role names and checks each is one a
// partition may hold: owner, admin, member, or a role some registered
// service namespace binds (service excluded: it is for service accounts).
func (mb *memberBusiness) validRoles(ctx context.Context, requested []string) ([]string, error) {
	desired := make([]string, 0, len(requested))
	for _, role := range requested {
		role = strings.TrimSpace(role)
		if role != "" && !slices.Contains(desired, role) {
			desired = append(desired, role)
		}
	}
	if len(desired) == 0 {
		return nil, connect.NewError(connect.CodeInvalidArgument, "at least one role is required")
	}
	namespaces, err := mb.deps.ServiceNamespaceRepo.ListAll(ctx)
	if err != nil {
		return nil, fmt.Errorf("list service namespaces: %w", err)
	}
	known := AssignableRoleNames(namespaces)
	for _, role := range desired {
		if !slices.Contains(known, role) {
			return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Sprintf("unknown role %q", role))
		}
	}
	slices.Sort(desired)
	return desired, nil
}

// AssignableRoleNames lists, sorted, the role names a partition member may
// hold: owner, admin and member, plus every role a registered namespace
// binds, except service.
func AssignableRoleNames(namespaces []*models.ServiceNamespace) []string {
	names := []string{authz.RoleOwner, authz.RoleAdmin, authz.RoleMember}
	for _, ns := range namespaces {
		for role := range ns.RoleBindings {
			if role != authz.RoleService && !slices.Contains(names, role) {
				names = append(names, role)
			}
		}
	}
	slices.Sort(names)
	return names
}

// RoleChange is the difference between held and desired role names.
type RoleChange struct {
	Add    []string
	Remove []string
}

// DiffRoles returns the roles to add and remove to go from held to desired.
func DiffRoles(held, desired []string) RoleChange {
	var change RoleChange
	for _, role := range desired {
		if !slices.Contains(held, role) {
			change.Add = append(change.Add, role)
		}
	}
	for _, role := range held {
		if !slices.Contains(desired, role) && !slices.Contains(change.Remove, role) {
			change.Remove = append(change.Remove, role)
		}
	}
	return change
}

// OwnerChanged reports whether the change grants or revokes owner.
func (c RoleChange) OwnerChanged() bool {
	return slices.Contains(c.Add, authz.RoleOwner) || slices.Contains(c.Remove, authz.RoleOwner)
}

// replaceRoles makes access hold exactly desired, then moves the Keto tuples:
// the removed roles' tuples are deleted and the access is re-synced. The two
// tuple sets are disjoint, so the order the events run in does not matter.
func (mb *memberBusiness) replaceRoles(
	ctx context.Context,
	access *models.Access,
	partition *models.Partition,
	desired []string,
	authority MemberAuthority,
) (*tenancyv1.AccessObject, error) {
	accessRoles, err := mb.deps.AccessRoleRepo.GetByAccessID(ctx, access.GetID())
	if err != nil {
		return nil, fmt.Errorf("load access roles: %w", err)
	}
	roleIDs := make([]string, 0, len(accessRoles))
	for _, accessRole := range accessRoles {
		roleIDs = append(roleIDs, accessRole.PartitionRoleID)
	}
	heldRoles, err := mb.deps.PartitionRoleRepo.GetRolesByID(ctx, roleIDs...)
	if err != nil {
		return nil, fmt.Errorf("load partition roles: %w", err)
	}
	nameByRoleID := make(map[string]string, len(heldRoles))
	held := make([]string, 0, len(heldRoles))
	for _, role := range heldRoles {
		nameByRoleID[role.GetID()] = role.Name
		held = append(held, role.Name)
	}

	change := DiffRoles(held, desired)
	if change.OwnerChanged() && !authority.ManagesOwners {
		return nil, ownerDenied()
	}
	var ownerRoleIDs []string
	if slices.Contains(change.Remove, authz.RoleOwner) {
		for _, accessRole := range accessRoles {
			if nameByRoleID[accessRole.PartitionRoleID] == authz.RoleOwner {
				ownerRoleIDs = append(ownerRoleIDs, accessRole.GetID())
			}
		}
		// Owner goes first, under the last-owner guard, before anything else
		// changes.
		if err = mb.retireOwnerRoles(ctx, access, ownerRoleIDs, authority); err != nil {
			return nil, err
		}
	}

	stamp := data.BaseModel{TenantID: access.TenantID, PartitionID: access.PartitionID}
	for _, name := range change.Add {
		role, roleErr := mb.ensurePartitionRole(ctx, partition, name)
		if roleErr != nil {
			return nil, roleErr
		}
		accessRole := &models.AccessRole{AccessID: access.GetID(), PartitionRoleID: role.GetID(), BaseModel: stamp}
		if err = mb.deps.AccessRoleRepo.Create(ctx, accessRole); err != nil {
			return nil, fmt.Errorf("add role %s: %w", name, err)
		}
	}
	for _, accessRole := range accessRoles {
		if slices.Contains(change.Remove, nameByRoleID[accessRole.PartitionRoleID]) &&
			!slices.Contains(ownerRoleIDs, accessRole.GetID()) {
			if err = mb.deps.AccessRoleRepo.Delete(ctx, accessRole.GetID()); err != nil {
				return nil, fmt.Errorf("remove role %s: %w", nameByRoleID[accessRole.PartitionRoleID], err)
			}
		}
	}

	mb.syncTuples(ctx, access, change, desired)

	obj, err := access.ToAPI(partition.ToAPI())
	if err != nil {
		return nil, err
	}
	obj.SetRoles(desired)
	return obj, nil
}

// ensurePartitionRole returns the partition's role named name, creating it
// when the partition has none yet.
func (mb *memberBusiness) ensurePartitionRole(
	ctx context.Context, partition *models.Partition, name string,
) (*models.PartitionRole, error) {
	role, err := partitionRoleByName(ctx, mb.deps.PartitionRoleRepo, partition.GetID(), name)
	if err != nil || role != nil {
		return role, err
	}
	role, err = mb.deps.PartitionRoleRepo.CreateOrGet(ctx, &models.PartitionRole{
		Name:      name,
		BaseModel: data.BaseModel{TenantID: partition.TenantID, PartitionID: partition.GetID()},
	})
	if err != nil {
		return nil, fmt.Errorf("create partition role %s: %w", name, err)
	}
	return role, nil
}

func (mb *memberBusiness) syncTuples(ctx context.Context, access *models.Access, change RoleChange, kept []string) {
	if mb.deps.EventsManager == nil {
		return
	}
	logger := util.Log(ctx).WithField("access_id", access.GetID())
	if len(change.Remove) > 0 {
		namespaces, err := mb.deps.ServiceNamespaceRepo.ListAll(ctx)
		if err != nil {
			logger.WithError(err).Warn("removed roles' tuples not deleted: service namespaces unavailable")
		} else {
			tuples := RemovedRoleTuples(access, change.Remove, kept, namespaces)
			if emitErr := mb.deps.EventsManager.Emit(ctx, events.EventKeyAuthzTupleDelete,
				events.TuplesToPayload(tuples)); emitErr != nil {
				logger.WithError(emitErr).Warn("failed to emit removed role tuple delete")
			}
		}
	}
	if emitErr := mb.deps.EventsManager.Emit(ctx, events.EventKeyAuthzAccessSync,
		data.JSONMap{"id": access.GetID()}); emitErr != nil {
		logger.WithError(emitErr).Warn("failed to emit access authz sync")
	}
}

// RemovedRoleTuples lists the Keto tuples to delete when access loses the
// removed roles and keeps the kept ones. On the root partition the service
// tuple goes only when no owner or admin role is kept.
func RemovedRoleTuples(
	access *models.Access, removed, kept []string, namespaces []*models.ServiceNamespace,
) []security.RelationTuple {
	path := fmt.Sprintf("%s/%s", access.TenantID, access.PartitionID)
	var tuples []security.RelationTuple
	privilegedRemoved := false
	base := authz.BuildAccessTuple(path, access.ProfileID)
	for _, role := range removed {
		for _, tuple := range authz.BuildRoleTuples(path, access.ProfileID, role, namespaces) {
			// tenancy_access#member is also the data-access tuple every
			// access holds; dropping the member role must not revoke it.
			if tuple != base {
				tuples = append(tuples, tuple)
			}
		}
		privilegedRemoved = privilegedRemoved || role == authz.RoleOwner || role == authz.RoleAdmin
	}
	privilegedKept := slices.Contains(kept, authz.RoleOwner) || slices.Contains(kept, authz.RoleAdmin)
	if authz.IsRootPartition(access.PartitionID) && privilegedRemoved && !privilegedKept {
		tuples = append(tuples, authz.BuildServiceAccessTuple(path, access.ProfileID))
	}
	return tuples
}
