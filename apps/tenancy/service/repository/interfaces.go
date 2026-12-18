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

package repository

import (
	"context"
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/pitabwire/frame/v3/datastore"
)

type TenantRepository interface {
	datastore.BaseRepository[*models.Tenant]
}

type PartitionRepository interface {
	datastore.BaseRepository[*models.Partition]
	GetByDomain(ctx context.Context, domain string) (*models.Partition, error)
	GetChildren(ctx context.Context, id string) ([]*models.Partition, error)
	GetParents(ctx context.Context, id string) ([]*models.Partition, error)
	CountByTenantID(ctx context.Context, tenantID string) (int64, error)
	// ListAll returns every partition (used by authz bootstrap).
	ListAll(ctx context.Context) ([]*models.Partition, error)
	// GetTenantRoot returns the tenant's root partition: its oldest top-level
	// partition (no parent, itself as parent, or a parent in another tenant).
	GetTenantRoot(ctx context.Context, tenantID string) (*models.Partition, error)
}
type PartitionRoleRepository interface {
	datastore.BaseRepository[*models.PartitionRole]
	GetByPartitionID(ctx context.Context, partitionID string) ([]*models.PartitionRole, error)
	GetDefaultByPartitionID(ctx context.Context, partitionID string) ([]*models.PartitionRole, error)
	GetRolesByID(ctx context.Context, id ...string) ([]*models.PartitionRole, error)
	GetByPartitionAndNames(ctx context.Context, partitionID string, names []string) ([]*models.PartitionRole, error)
	// RetireGrants takes the role away from every access holding it, in one
	// short transaction: it bumps each holder's roles_version (one at a time,
	// in id order, as every role write does), then retires the live
	// access-role rows, and with retireRole the role itself. A sync already
	// in flight for a holder then sees the change and runs again. It returns
	// the holders.
	RetireGrants(ctx context.Context, partitionRoleID string, retireRole bool) ([]*models.Access, error)
	// CreateOrGet inserts role, or returns the partition's live role with the
	// same name when one exists (the unique index decides).
	CreateOrGet(ctx context.Context, role *models.PartitionRole) (*models.PartitionRole, error)
	// ListByNormalisedNames lists every live role, across all partitions,
	// whose lower-cased, trimmed name is one of names or starts with prefix
	// (when prefix is set).
	ListByNormalisedNames(ctx context.Context, names []string, prefix string) ([]*models.PartitionRole, error)
}

type PageRepository interface {
	datastore.BaseRepository[*models.Page]
	GetByPartitionAndName(ctx context.Context, partitionID string, name string) (*models.Page, error)
	ListByPartition(ctx context.Context, partitionID string) ([]*models.Page, error)
}

type AccessRepository interface {
	datastore.BaseRepository[*models.Access]
	GetByPartitionAndProfile(ctx context.Context, partitionID string, profile string) (*models.Access, error)
	// GetLiveFromPrimary is GetByPartitionAndProfile read from the primary: it
	// sees an access another process has just created or removed.
	GetLiveFromPrimary(ctx context.Context, partitionID, profileID string) (*models.Access, error)
	// GetIncludingRemoved reads the access from the primary, soft-deleted or
	// not.
	GetIncludingRemoved(ctx context.Context, accessID string) (*models.Access, error)
	// ListRemovedWithoutLive lists, from the primary and in id order after
	// afterID, at most limit removed accesses whose profile has no live
	// access to the partition: the latest removed one of each such pair.
	ListRemovedWithoutLive(ctx context.Context, afterID string, limit int) ([]*models.Access, error)
	ListByPartition(ctx context.Context, partitionID string) ([]*models.Access, error)
	ListByProfileID(ctx context.Context, profileID string) ([]*models.Access, error)
	// RolesVersion reads the access's roles_version from the primary.
	RolesVersion(ctx context.Context, accessID string) (int64, error)
	CountByPartitionID(ctx context.Context, partitionID string) (int64, error)
}
type AccessRoleRepository interface {
	datastore.BaseRepository[*models.AccessRole]
	GetByAccessID(ctx context.Context, accessID string) ([]*models.AccessRole, error)
	// RoleNamesByAccessIDs returns the role names held through each access,
	// keyed by access id, in one query.
	RoleNamesByAccessIDs(ctx context.Context, accessIDs []string) (map[string][]string, error)
	// LiveRoleNames reads, from the primary, the names of the live roles the
	// access holds.
	LiveRoleNames(ctx context.Context, accessID string) ([]string, error)
	// RoleNamesIncludingRemoved reads, from the primary, the names of every
	// role the access held, its retired grants included.
	RoleNamesIncludingRemoved(ctx context.Context, accessID string) ([]string, error)
	// CountAccessesWithRole counts the partition's live accesses, other than
	// excludeAccessID, that hold the named role.
	CountAccessesWithRole(ctx context.Context, partitionID, roleName, excludeAccessID string) (int64, error)
	// AddRole, RemoveRole, RemoveAccess and ReplaceRoles change an access's
	// roles in one short transaction on the primary that first bumps the
	// access's roles_version, so role writes on one access run one after
	// another, each seeing the rows the previous one committed. guard sees
	// the held role names and may refuse. Taking owner away also writes the
	// partition's owners_version and needs another owner (ErrLastOwner).
	//
	// AddRole adds the role unless the access already holds it, returning the
	// live row and whether it was created.
	AddRole(ctx context.Context, access *models.Access, partitionRoleID, roleName string, guard RoleGuard) (*models.AccessRole, bool, error)
	// RemoveRole retires one access-role row, returning its role name and the
	// role names the access keeps.
	RemoveRole(ctx context.Context, access *models.Access, accessRoleID string, guard RoleGuard) (string, []string, error)
	// RemoveAccess retires the access with all its role rows, returning the
	// role names it held.
	RemoveAccess(ctx context.Context, access *models.Access, guard RoleGuard) ([]string, error)
	// ReplaceRoles makes the access hold exactly the desired roles (name ->
	// partition role id) in one short transaction on the primary. It first
	// bumps the access's roles_version, so concurrent replacements on the
	// access run one after another and each diffs against the rows the last
	// one committed. guard sees the held role names and may refuse. Removing
	// owner also writes the partition's owners_version and needs another
	// owner (ErrLastOwner).
	ReplaceRoles(ctx context.Context, access *models.Access, desired map[string]string, guard func(held []string) error) error
	// CountActiveWithRole counts the live accesses on partitionID that hold
	// the partition role named roleName (an access that is inactive or
	// deleted does not count).
	CountActiveWithRole(ctx context.Context, partitionID, roleName string) (int64, error)
	// ListByPartitionRoleIncludingDeleted lists the access roles, live and
	// soft-deleted, that grant the partition role.
	ListByPartitionRoleIncludingDeleted(ctx context.Context, partitionRoleID string) ([]*models.AccessRole, error)
}

type ClientRepository interface {
	datastore.BaseRepository[*models.Client]
	GetByClientID(ctx context.Context, clientID string) (*models.Client, error)
	GetByIDIncludingDeleted(ctx context.Context, id string) (*models.Client, error)
	// ListPendingHydraRemoval returns soft-deleted clients whose Hydra client
	// has not been confirmed removed since they were deleted.
	ListPendingHydraRemoval(ctx context.Context, limit int) ([]*models.Client, error)
	// MarkHydraRemoved records that a soft-deleted client's Hydra client is gone.
	MarkHydraRemoved(ctx context.Context, id string) error
	ListByPartition(ctx context.Context, partitionID string) ([]*models.Client, error)
	ListByServiceAccountID(ctx context.Context, serviceAccountID string) ([]*models.Client, error)
	CountByPartitionID(ctx context.Context, partitionID string) (int64, error)
}

type OAuthClientRecipientRepository interface {
	datastore.BaseRepository[*models.OAuthClientRecipient]
	ListByClientRef(ctx context.Context, clientRef string) ([]*models.OAuthClientRecipient, error)
	ReplaceForClient(ctx context.Context, client *models.Client, audiences []string) error
}

type ServiceAccountRepository interface {
	datastore.BaseRepository[*models.ServiceAccount]
	GetByIDPrimary(ctx context.Context, id string) (*models.ServiceAccount, error)
	GetByPartitionAndProfile(ctx context.Context, partitionID, profileID string) (*models.ServiceAccount, error)
	GetByClientAndProfile(ctx context.Context, clientID, profileID string) (*models.ServiceAccount, error)
	GetByClientID(ctx context.Context, clientID string) (*models.ServiceAccount, error)
	GetByClientRef(ctx context.Context, clientRef string) (*models.ServiceAccount, error)
	ListByPartition(ctx context.Context, partitionID string) ([]*models.ServiceAccount, error)
	ListByProfileID(ctx context.Context, profileID string) ([]*models.ServiceAccount, error)
	// ListAll returns every service account (used by authz bootstrap).
	ListAll(ctx context.Context) ([]*models.ServiceAccount, error)
	CountByPartitionID(ctx context.Context, partitionID string) (int64, error)
}

type AuthorizationGrant struct {
	Namespace   string
	Scope       string
	Permissions []string
	// TargetPartitionID anchors the grant on a partition other than the
	// service account's home partition (empty = home partition).
	TargetPartitionID string
}

// PlatformManaged reports whether the grant is outside what the v2 API can
// express: a grant anchored on a partition other than the home partition, or
// a descendants-scoped grant.
func (g AuthorizationGrant) PlatformManaged() bool {
	return g.TargetPartitionID != "" || g.Scope == models.AuthorizationScopePartitionDescendants
}

type AuthorizationPolicyState struct {
	Policy *models.ServiceAccountAuthorizationPolicy
	Grants []AuthorizationGrant
}

type ServiceAccountAuthorizationPolicyRepository interface {
	datastore.BaseRepository[*models.ServiceAccountAuthorizationPolicy]
	GetByServiceAccountID(ctx context.Context, serviceAccountID string) (*AuthorizationPolicyState, error)
	ListPending(ctx context.Context) ([]*models.ServiceAccountAuthorizationPolicy, error)
	ListByNamespace(ctx context.Context, namespace string) ([]*models.ServiceAccountAuthorizationPolicy, error)
	// ListByTreeAnchors returns the policies holding a partition_tree or
	// partition_descendants grant anchored (on the home partition or a target
	// partition) on any of partitionIDs.
	ListByTreeAnchors(ctx context.Context, partitionIDs []string) ([]*models.ServiceAccountAuthorizationPolicy, error)
	// HasDescendantsGrant reports whether a live service account bound to
	// profileID holds permission in namespace through a partition_descendants
	// grant anchored on anchorPartitionID.
	HasDescendantsGrant(ctx context.Context, profileID, namespace, permission, anchorPartitionID string) (bool, error)
	Replace(ctx context.Context, serviceAccount *models.ServiceAccount, grants []AuthorizationGrant) (*models.ServiceAccountAuthorizationPolicy, error)
	RecordFailure(ctx context.Context, policyID string, generation int64, code, message string, nextAttempt time.Time) error
	ListAppliedTuples(ctx context.Context, policyID string) ([]*models.ServiceAccountAppliedTuple, error)
	ReplaceAppliedState(
		ctx context.Context,
		policy *models.ServiceAccountAuthorizationPolicy,
		tuples []*models.ServiceAccountAppliedTuple,
	) error
}

type AuthContractRepository interface {
	CreateOAuthClient(ctx context.Context, client *models.Client, recipients []string) error
	// BindServiceAccountProfile claims a bot profile for a tenant; it returns
	// ErrProfileBoundToAnotherTenant when another tenant already owns it.
	BindServiceAccountProfile(ctx context.Context, profileID, tenantID, partitionID string) error
	// ReclaimServiceAccountProfile binds a profile to a tenant even when
	// another tenant holds it (root reclaiming a platform bot).
	ReclaimServiceAccountProfile(ctx context.Context, profileID, tenantID, partitionID string) error
	CreateServiceAccount(
		ctx context.Context,
		serviceAccount *models.ServiceAccount,
		client *models.Client,
		recipients []string,
		grants []AuthorizationGrant,
	) (*models.ServiceAccountAuthorizationPolicy, error)
	UpdateOAuthClient(ctx context.Context, client *models.Client, fields []string, recipients []string) error
	UpdateServiceAccount(
		ctx context.Context,
		serviceAccount *models.ServiceAccount,
		serviceAccountFields []string,
		client *models.Client,
		clientFields []string,
		recipients []string,
		replaceRecipients bool,
		grants []AuthorizationGrant,
		replacePolicy bool,
	) (*models.ServiceAccountAuthorizationPolicy, error)
	FinalizeServiceAccountRemoval(ctx context.Context, serviceAccountID string) (string, error)
}
