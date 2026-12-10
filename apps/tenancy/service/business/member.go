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
	"github.com/antinvestor/common/freshlogin"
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
	if slices.Contains(desired, authz.RoleOwner) {
		// Checked before any profile or access is created.
		if err = authorizeOwnerChange(ctx, authority); err != nil {
			return nil, err
		}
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
	if len(roles) == 1 && roles[0].Name == authz.RoleOwner {
		if err = authorizeOwnerChange(ctx, authority); err != nil {
			return nil, err
		}
	}
	if access, accessErr := mb.deps.AccessRepo.GetByID(ctx, req.GetAccessId()); accessErr == nil {
		audit.WithTarget(ctx, access.ProfileID)
	}
	obj, err := mb.deps.Access.CreateAccessRoleGuarded(ctx, req, ownerGuard(ctx, authority))
	return obj, memberError(err)
}

func (mb *memberBusiness) RemoveAccessRole(
	ctx context.Context, req *tenancyv1.RemoveAccessRoleRequest, authority MemberAuthority,
) error {
	if accessRole, err := mb.deps.AccessRoleRepo.GetByID(ctx, req.GetId()); err == nil {
		if access, accessErr := mb.deps.AccessRepo.GetByID(ctx, accessRole.AccessID); accessErr == nil {
			audit.WithTarget(ctx, access.ProfileID)
		}
	}
	return memberError(mb.deps.Access.RemoveAccessRoleGuarded(ctx, req, ownerGuard(ctx, authority)))
}

func (mb *memberBusiness) RemoveAccess(
	ctx context.Context, req *tenancyv1.RemoveAccessRequest, authority MemberAuthority,
) error {
	if access, err := mb.deps.AccessRepo.GetByID(ctx, req.GetId()); err == nil {
		audit.WithTarget(ctx, access.ProfileID)
	}
	return memberError(mb.deps.Access.RemoveAccessGuarded(ctx, req, ownerGuard(ctx, authority)))
}

// ownerGuard refuses, inside the role write, granting or taking the owner
// role (including removing an access that holds it) unless the caller
// manages owners and has signed in freshly (authorizeOwnerChange).
func ownerGuard(ctx context.Context, authority MemberAuthority) repository.RoleGuard {
	return func(held []string, role string) error {
		touchesOwner := role == authz.RoleOwner || (role == "" && slices.Contains(held, authz.RoleOwner))
		if touchesOwner {
			return authorizeOwnerChange(ctx, authority)
		}
		return nil
	}
}

// memberError maps the last-owner refusal of the repository.
func memberError(err error) error {
	if errors.Is(err, repository.ErrLastOwner) {
		return lastOwner()
	}
	return err
}

// emitAccessSync queues the access's Keto sync, which writes the tuples of
// the roles it holds and deletes those of the roles it does not: one
// idempotent event, so concurrent changes converge on the latest rows.
func (mb *memberBusiness) emitAccessSync(ctx context.Context, access *models.Access) {
	if mb.deps.EventsManager == nil {
		return
	}
	if err := mb.deps.EventsManager.Emit(ctx, events.EventKeyAuthzAccessSync,
		data.JSONMap{"id": access.GetID()}); err != nil {
		util.Log(ctx).WithError(err).WithField("access_id", access.GetID()).Warn("failed to emit access authz sync")
	}
}

// dropRootServiceTuple deletes the root service tuple of an access left with
// neither owner nor admin on the root partition. The access sync never
// deletes it (service accounts hold it without access roles). A sync running
// at the same moment could write it back; that costs little, since Frame's
// tenancy checker self-heals the service tuple for internal callers anyway and
// a demoted root user loses the internal role at the next sign-in.
func (mb *memberBusiness) dropRootServiceTuple(ctx context.Context, access *models.Access, kept []string) {
	if mb.deps.EventsManager == nil || !authz.IsRootPartition(access.PartitionID) ||
		slices.Contains(kept, authz.RoleOwner) || slices.Contains(kept, authz.RoleAdmin) {
		return
	}
	path := fmt.Sprintf("%s/%s", access.TenantID, access.PartitionID)
	tuples := []security.RelationTuple{authz.BuildServiceAccessTuple(path, access.ProfileID)}
	if err := mb.deps.EventsManager.Emit(ctx, events.EventKeyAuthzTupleDelete, events.TuplesToPayload(tuples)); err != nil {
		util.Log(ctx).WithError(err).WithField("access_id", access.GetID()).Warn("failed to emit root service tuple delete")
	}
}

// authorizeOwnerChange allows a grant or revocation of the owner role: the
// caller must manage owners (else PermissionDenied) and, being a person, must
// have signed in within the last five minutes (else Unauthenticated "fresh
// login required", which clients answer by re-authenticating and retrying).
func authorizeOwnerChange(ctx context.Context, authority MemberAuthority) error {
	if !authority.ManagesOwners {
		return ownerDenied()
	}
	return freshlogin.Require(ctx, freshlogin.DefaultMaxAge)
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
	return authz.AssignableRoles(namespaces)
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

// replaceRoles makes access hold exactly desired. The partition's roles for
// the desired names are resolved (or created) first; the diff against the
// held rows and its application then run in one repository transaction that
// serialises replacements on the access, so concurrent calls cannot mix or
// empty the set: the rows always end as one caller's desired set. The owner
// rules are checked against the rows as that transaction sees them. Keto
// follows through the converging access sync.
func (mb *memberBusiness) replaceRoles(
	ctx context.Context,
	access *models.Access,
	partition *models.Partition,
	desired []string,
	authority MemberAuthority,
) (*tenancyv1.AccessObject, error) {
	// A caller who may grant owner and asks for it signs in freshly before
	// anything is written, the partition's owner role included. The held roles
	// are only known inside the transaction below, so this check runs even
	// when the owner role ends up unchanged: an owner or operator who sends a
	// role set containing owner (e.g. editing another owner's other roles)
	// re-authenticates. Callers who may not manage owners are left to the
	// guard below: keeping an owner's role as it is needs no fresh login, and
	// changing it is denied.
	if authority.ManagesOwners && slices.Contains(desired, authz.RoleOwner) {
		if err := freshlogin.Require(ctx, freshlogin.DefaultMaxAge); err != nil {
			return nil, err
		}
	}
	roleIDs := make(map[string]string, len(desired))
	for _, name := range desired {
		role, err := mb.ensurePartitionRole(ctx, partition, name)
		if err != nil {
			return nil, err
		}
		roleIDs[name] = role.GetID()
	}

	err := mb.deps.AccessRoleRepo.ReplaceRoles(ctx, access, roleIDs, func(held []string) error {
		if DiffRoles(held, desired).OwnerChanged() {
			return authorizeOwnerChange(ctx, authority)
		}
		return nil
	})
	if errors.Is(err, repository.ErrLastOwner) {
		return nil, lastOwner()
	}
	if err != nil {
		return nil, err
	}

	mb.emitAccessSync(ctx, access)
	mb.dropRootServiceTuple(ctx, access, desired)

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
		if role == "" {
			continue // a row whose partition role was deleted has no tuples
		}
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
