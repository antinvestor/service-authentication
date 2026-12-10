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

package handlers

import (
	"context"
	"fmt"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/security/authorizer"
	"google.golang.org/protobuf/types/known/structpb"
)

// ListAdminManifests returns the admin wizards the caller may use on a
// partition (business.ListAdminManifests does the filtering).
func (prtSrv *TenancyServer) ListAdminManifests(
	ctx context.Context,
	req *tenancyv1.ListAdminManifestsRequest,
) (*tenancyv1.ListAdminManifestsResponse, error) {
	if err := requireOwnPartitionUnlessOperator(ctx, req.GetPartitionId()); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	manifests, err := business.ListAdminManifests(ctx, business.AdminManifestListDeps{
		AdminManifestRepo: prtSrv.AdminManifestRepo,
		PartitionRepo:     prtSrv.PartitionRepo,
		Authorizer:        prtSrv.svc.SecurityManager().GetAuthorizer(ctx),
	}, req.GetPartitionId())
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	out := make([]*structpb.Struct, 0, len(manifests))
	for _, manifest := range manifests {
		value, convErr := structpb.NewStruct(manifest)
		if convErr != nil {
			return nil, prtSrv.toAPIError(fmt.Errorf("encode admin manifest: %w", convErr))
		}
		out = append(out, value)
	}
	return &tenancyv1.ListAdminManifestsResponse{Manifests: out}, nil
}

// CheckPartitionSetup reports whether the partition wizard is complete. The
// caller needs partition_view over the partition checked.
func (prtSrv *TenancyServer) CheckPartitionSetup(
	ctx context.Context,
	req *tenancyv1.CheckPartitionSetupRequest,
) (*tenancyv1.CheckPartitionSetupResponse, error) {
	if err := requireOwnPartitionUnlessOperator(ctx, req.GetPartitionId()); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	// Empty means the caller's own partition, as in ListAdminManifests.
	partitionID := req.GetPartitionId()
	if partitionID == "" {
		partitionID = security.ClaimsFromContext(ctx).GetPartitionID()
	}
	if err := prtSrv.partitionAuthz.authorizePartition(ctx, authz.PermissionPartitionView, partitionID); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	result, err := business.CheckPartitionSetup(ctx, business.PartitionSetupDeps{
		PartitionRepo:  prtSrv.PartitionRepo,
		AccessRoleRepo: prtSrv.AccessRoleRepo,
	}, partitionID)
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	return &tenancyv1.CheckPartitionSetupResponse{Result: result}, nil
}

// requireOwnPartitionUnlessOperator refuses a request naming a partition
// other than the caller's own unless the caller is a platform operator
// (internal role). partition_view alone does not decide this: it is checked
// on the caller's own path, and a member may hold it on other partitions.
func requireOwnPartitionUnlessOperator(ctx context.Context, partitionID string) error {
	claims := security.ClaimsFromContext(ctx)
	if claims == nil {
		return authorizer.ErrInvalidSubject
	}
	if partitionID == "" || partitionID == claims.GetPartitionID() || claims.IsInternalSystem() {
		return nil
	}
	return authorizer.NewPermissionDeniedError(
		security.ObjectRef{Namespace: authz.NamespaceTenancy, ID: tenancyPath(claims.GetTenantID(), partitionID)},
		authz.PermissionPartitionView,
		security.SubjectRef{Namespace: security.NamespaceProfile, ID: claims.GetProfileID()},
		"only platform operators may name another partition",
	)
}
