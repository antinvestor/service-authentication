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
	"strings"

	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/security"
)

// PartitionSetupDeps are what CheckPartitionSetup reads.
type PartitionSetupDeps struct {
	PartitionRepo  repository.PartitionRepository
	AccessRoleRepo repository.AccessRoleRepository
}

// CheckPartitionSetup reports whether the partition wizard is done: the
// partition has a branding name, a valid primary colour and at least one
// active owner. The caller is authorised on the partition beforehand.
func CheckPartitionSetup(
	ctx context.Context, deps PartitionSetupDeps, partitionID string,
) (*commonv1.ProbeResult, error) {
	// Authorisation is on the target partition (handler); a platform
	// operator may check a partition outside its own tenancy scope.
	readCtx := security.SkipTenancyChecksOnClaims(ctx)
	partition, err := deps.PartitionRepo.GetByID(readCtx, partitionID)
	if err != nil {
		return nil, err
	}

	var missing []string
	if name, _ := partition.Properties[PropBrandingName].(string); validateBrandingName(name) != nil {
		missing = append(missing, "a branding name")
	}
	if colour, _ := partition.Properties[PropBrandingPrimaryColour].(string); !propertyColourRegexp.MatchString(colour) {
		missing = append(missing, "a primary colour")
	}
	owners, err := deps.AccessRoleRepo.CountActiveWithRole(readCtx, partitionID, authz.RoleOwner)
	if err != nil {
		return nil, fmt.Errorf("count partition owners: %w", err)
	}
	if owners == 0 {
		missing = append(missing, "an active owner")
	}

	if len(missing) == 0 {
		return &commonv1.ProbeResult{State: commonv1.ProbeResult_COMPLETE}, nil
	}
	return &commonv1.ProbeResult{
		State:   commonv1.ProbeResult_INCOMPLETE,
		Message: "The partition needs " + strings.Join(missing, ", ") + ".",
	}, nil
}
