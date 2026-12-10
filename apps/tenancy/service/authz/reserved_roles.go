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

package authz

import (
	"slices"
	"strings"
)

// reservedRoleNames grant platform privilege when they appear as a role:
//   - internal: Frame's internal-system role (security.ConstantSystemInternalRole,
//     matched case-insensitively). It skips tenancy checks, honours the
//     X-Tenant-Id/X-Partition-Id headers and self-heals tenancy_access#service.
//   - external: the external service-account role; the token webhook passes
//     internal/external sessions through as non-user tokens.
//   - service: a held role is written as tenancy_access#<role> and
//     <namespace>#<role>, so a service role is service-account data access.
//   - system and system_*: platform service-account role and scope names
//     (system_internal, system_external, system_int, system_ext).
var reservedRoleNames = []string{"internal", "external", RoleService, "system"} //nolint:gochecknoglobals // reserved names

const reservedRolePrefix = "system_"

// IsReservedRoleName reports whether name, trimmed and in any case, is a
// platform role no partition role, access role or partition default_role
// may carry. Permission manifests bind the service role legitimately, so
// manifest validation must exempt RoleService.
func IsReservedRoleName(name string) bool {
	normalised := strings.ToLower(strings.TrimSpace(name))
	return slices.Contains(reservedRoleNames, normalised) || strings.HasPrefix(normalised, reservedRolePrefix)
}

// ReservedRoleNames returns the exact reserved names; names starting with
// ReservedRolePrefix are reserved too.
func ReservedRoleNames() []string { return slices.Clone(reservedRoleNames) }

// ReservedRolePrefix starts every reserved system_* role name.
const ReservedRolePrefix = reservedRolePrefix
