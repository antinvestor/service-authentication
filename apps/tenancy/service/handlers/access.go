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
	"errors"

	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v1/tenancyv1connect"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/security/authorizer"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// toAPIError maps business, authorization and storage errors to Connect
// errors. connect v2 sends only a *connect.Error's message to the client.
func (prtSrv *TenancyServer) toAPIError(err error) error {
	if err == nil {
		return nil
	}
	if cerr := (*connect.Error)(nil); errors.As(err, &cerr) {
		return cerr
	}
	var permErr *authorizer.PermissionDeniedError
	if errors.As(err, &permErr) ||
		errors.Is(err, authorizer.ErrInvalidSubject) || errors.Is(err, authorizer.ErrInvalidObject) {
		return authorizer.ToConnectError(err)
	}
	if data.ErrorIsNoRows(err) {
		return connect.NewError(connect.CodeNotFound, err.Error()).WithCause(err)
	}
	if errors.Is(err, business.ErrInvalidPartitionProperties) {
		return connect.NewError(connect.CodeInvalidArgument, err.Error()).WithCause(err)
	}
	if errors.Is(err, repository.ErrUpdateConflict) {
		return connect.NewError(connect.CodeAborted, err.Error()).WithCause(err)
	}
	// Downstream gRPC failures (Keto, for one) keep their code; gRPC and
	// Connect share the numbering.
	if st, ok := status.FromError(err); ok && st.Code() != codes.Unknown {
		return connect.NewError(connect.Code(st.Code()), err.Error()).WithCause(err)
	}
	return data.ErrorConvertToAPI(err)
}

func (prtSrv *TenancyServer) CreateAccess(
	ctx context.Context,
	req *tenancyv1.CreateAccessRequest,
) (*tenancyv1.CreateAccessResponse, error) {
	if err := prtSrv.authorizeOnPartition(ctx, authz.PermissionAccessManage, req.GetPartitionId(), "partition_id"); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	ctx = authorizedScope(ctx)
	access, err := prtSrv.AccessBusiness.CreateAccess(ctx, req)
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	return &tenancyv1.CreateAccessResponse{Data: access}, nil
}

func (prtSrv *TenancyServer) GetAccess(
	ctx context.Context,
	req *tenancyv1.GetAccessRequest,
) (*tenancyv1.GetAccessResponse, error) {
	var authzErr error
	if req.GetAccessId() != "" {
		authzErr = prtSrv.authorizeOnAccess(ctx, authz.PermissionAccessView, req.GetAccessId())
	} else {
		authzErr = prtSrv.authorizeOnPartition(ctx, authz.PermissionAccessView, req.GetPartitionId(), "access_id or partition_id")
	}
	if authzErr != nil {
		return nil, prtSrv.toAPIError(authzErr)
	}
	ctx = authorizedScope(ctx)
	access, err := prtSrv.AccessBusiness.GetAccess(ctx, req)
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	return &tenancyv1.GetAccessResponse{Data: access}, nil
}

func (prtSrv *TenancyServer) RemoveAccess(
	ctx context.Context,
	req *tenancyv1.RemoveAccessRequest,
) (*tenancyv1.RemoveAccessResponse, error) {
	if err := prtSrv.authorizeOnAccess(ctx, authz.PermissionAccessManage, req.GetId()); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	ctx = authorizedScope(ctx)
	authority, err := prtSrv.memberAuthorityOnAccess(ctx, req.GetId())
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	err = prtSrv.MemberBusiness.RemoveAccess(ctx, req, authority)
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	return &tenancyv1.RemoveAccessResponse{
		Succeeded: true,
	}, nil
}

func (prtSrv *TenancyServer) ListAccess(
	ctx context.Context,
	req *tenancyv1.ListAccessRequest,
	stream tenancyv1connect.TenancyServiceListAccessServerStream,
) error {
	response, err := prtSrv.listAccess(ctx, req)
	if err != nil {
		return prtSrv.toAPIError(err)
	}
	return stream.Send(&tenancyv1.ListAccessResponse{Data: response})
}

// listAccess authorises and loads what ListAccess streams.
func (prtSrv *TenancyServer) listAccess(
	ctx context.Context,
	req *tenancyv1.ListAccessRequest,
) ([]*tenancyv1.AccessObject, error) {
	if req.GetPartitionId() != "" {
		if err := prtSrv.authorizeOnPartition(ctx, authz.PermissionAccessView, req.GetPartitionId(), "partition_id"); err != nil {
			return nil, err
		}
		ctx = authorizedScope(ctx)
	} else if claims := security.ClaimsFromContext(ctx); claims != nil && claims.IsInternalSystem() {
		// Internal services resolve a person's accesses across tenants (for
		// example Tradeflow listing every business linked to a profile). The
		// visibleAccesses filter below still checks access_view on each
		// returned partition, so platform scope only lets the query see the
		// rows; it never widens what is returned.
		ctx = repository.PlatformScope(ctx)
	}
	accesses, err := prtSrv.AccessBusiness.ListAccess(ctx, req)
	if err != nil {
		return nil, err
	}
	// Listing by profile spans partitions: a caller sees its own accesses, and
	// another profile's only in partitions it may view access in.
	if req.GetPartitionId() == "" && req.GetProfileId() != callerProfileID(ctx) {
		accesses, err = prtSrv.visibleAccesses(ctx, accesses)
		if err != nil {
			return nil, err
		}
	}
	return accesses, nil
}

func (prtSrv *TenancyServer) CreateAccessRole(
	ctx context.Context,
	req *tenancyv1.CreateAccessRoleRequest,
) (*tenancyv1.CreateAccessRoleResponse, error) {
	if err := prtSrv.authorizeAccessRoleGrant(ctx, req.GetAccessId(), req.GetPartitionRoleId()); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	ctx = authorizedScope(ctx)
	authority, err := prtSrv.memberAuthorityOnAccess(ctx, req.GetAccessId())
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	accessRole, err := prtSrv.MemberBusiness.CreateAccessRole(ctx, req, authority)
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	return &tenancyv1.CreateAccessRoleResponse{Data: accessRole}, nil
}

func (prtSrv *TenancyServer) ListAccessRole(
	ctx context.Context,
	req *tenancyv1.ListAccessRoleRequest,
	stream tenancyv1connect.TenancyServiceListAccessRoleServerStream,
) error {
	response, err := prtSrv.listAccessRole(ctx, req)
	if err != nil {
		return prtSrv.toAPIError(err)
	}
	return stream.Send(response)
}

// listAccessRole authorises and loads what ListAccessRole streams.
func (prtSrv *TenancyServer) listAccessRole(
	ctx context.Context,
	req *tenancyv1.ListAccessRoleRequest,
) (*tenancyv1.ListAccessRoleResponse, error) {
	if err := prtSrv.authorizeOnAccess(ctx, authz.PermissionAccessView, req.GetAccessId()); err != nil {
		return nil, err
	}
	ctx = authorizedScope(ctx)
	accessRoleList, err := prtSrv.AccessBusiness.ListAccessRoles(ctx, req)
	if err != nil {
		return nil, err
	}
	return accessRoleList, nil
}

func (prtSrv *TenancyServer) RemoveAccessRole(
	ctx context.Context,
	req *tenancyv1.RemoveAccessRoleRequest,
) (*tenancyv1.RemoveAccessRoleResponse, error) {
	if err := prtSrv.authorizeOnAccessRole(ctx, authz.PermissionPermissionGrant, req.GetId()); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	ctx = authorizedScope(ctx)
	accessRole, err := prtSrv.AccessRoleRepo.GetByID(ctx, req.GetId())
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	authority, err := prtSrv.memberAuthorityOnAccess(ctx, accessRole.AccessID)
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	err = prtSrv.MemberBusiness.RemoveAccessRole(ctx, req, authority)
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	return &tenancyv1.RemoveAccessRoleResponse{
		Succeeded: true,
	}, nil
}

// InviteMember gives the person with the contact access to the partition
// with the given roles.
func (prtSrv *TenancyServer) InviteMember(
	ctx context.Context,
	req *tenancyv1.InviteMemberRequest,
) (*tenancyv1.InviteMemberResponse, error) {
	if err := prtSrv.authorizeOnPartition(ctx, authz.PermissionAccessManage, req.GetPartitionId(), "partition_id"); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	if err := prtSrv.partitionAuthz.authorizePartition(ctx, authz.PermissionPermissionGrant, req.GetPartitionId()); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	ctx = authorizedScope(ctx)
	authority, err := prtSrv.memberAuthority(ctx, req.GetPartitionId())
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	resp, err := prtSrv.MemberBusiness.InviteMember(ctx, req, authority)
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	return resp, nil
}

// SetAccessRoles replaces the roles held through an access.
func (prtSrv *TenancyServer) SetAccessRoles(
	ctx context.Context,
	req *tenancyv1.SetAccessRolesRequest,
) (*tenancyv1.SetAccessRolesResponse, error) {
	if err := prtSrv.authorizeOnAccess(ctx, authz.PermissionPermissionGrant, req.GetAccessId()); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	ctx = authorizedScope(ctx)
	authority, err := prtSrv.memberAuthorityOnAccess(ctx, req.GetAccessId())
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	access, err := prtSrv.MemberBusiness.SetAccessRoles(ctx, req, authority)
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	return &tenancyv1.SetAccessRolesResponse{Access: access}, nil
}

// memberAuthorityOnAccess is memberAuthority over the access's partition.
func (prtSrv *TenancyServer) memberAuthorityOnAccess(ctx context.Context, accessID string) (business.MemberAuthority, error) {
	access, err := prtSrv.AccessRepo.GetByID(authorityLookup(ctx), accessID)
	if err != nil {
		return business.MemberAuthority{}, err
	}
	return prtSrv.memberAuthority(ctx, access.PartitionID)
}

// memberAuthority decides whether the caller may grant or revoke the owner
// role on the partition: it holds owner there or on an authority partition
// above it (see partitionAuthorizer.authorityPartitions; owner on the platform
// root included), or it has platform permission_grant (root admins).
func (prtSrv *TenancyServer) memberAuthority(ctx context.Context, partitionID string) (business.MemberAuthority, error) {
	target, err := prtSrv.PartitionRepo.GetByID(authorityLookup(ctx), partitionID)
	if err != nil {
		return business.MemberAuthority{}, err
	}
	owns, err := prtSrv.partitionAuthz.permits(ctx, authz.RoleOwner, target)
	if err != nil || owns {
		return business.MemberAuthority{ManagesOwners: owns}, err
	}
	// A service account holding permission_grant on this partition (for
	// example service-tradeflow provisioning a workspace owner) may manage
	// owners there. Human admins still need owner or platform authority, so a
	// partition admin cannot promote themselves to owner.
	if claims := security.ClaimsFromContext(ctx); claims != nil && serviceAccountIDFromClaims(claims) != "" {
		granted, grantErr := prtSrv.partitionAuthz.permits(ctx, authz.PermissionPermissionGrant, target)
		if grantErr != nil || granted {
			return business.MemberAuthority{ManagesOwners: granted}, grantErr
		}
	}
	platform, err := prtSrv.partitionAuthz.platform(ctx, authz.PermissionPermissionGrant)
	return business.MemberAuthority{ManagesOwners: platform}, err
}

func (prtSrv *TenancyServer) visibleAccesses(
	ctx context.Context,
	accesses []*tenancyv1.AccessObject,
) ([]*tenancyv1.AccessObject, error) {
	filter, err := prtSrv.partitionAuthz.filter(ctx, authz.PermissionAccessView)
	if err != nil {
		return nil, err
	}
	visible := make([]*tenancyv1.AccessObject, 0, len(accesses))
	for _, access := range accesses {
		allowed, allowErr := filter.allows(ctx, access.GetPartition().GetId())
		if allowErr != nil {
			return nil, allowErr
		}
		if allowed {
			visible = append(visible, access)
		}
	}
	return visible, nil
}
