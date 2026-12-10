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

	"connectrpc.com/connect/v2"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
)

// Target authorisation for the tenancy RPCs that act on one partition's
// resources (access, access roles, pages, OAuth clients, service accounts),
// read partitions, or act on a tenant. Each handler resolves the partition
// the resource belongs to and checks the RPC's permission there through
// partitionAuthorizer (target, tenant root for top-level partitions, or
// platform authority). The function-access interceptor still runs first on
// the caller's own path; this check is in addition to it.

// requireTarget refuses a request that names no target, before any lookup.
func requireTarget(value, field string) error {
	if value == "" {
		return connect.NewError(connect.CodeInvalidArgument, fmt.Sprintf("%s is required", field))
	}
	return nil
}

func (prtSrv *TenancyServer) authorizeOnPartition(ctx context.Context, permission, partitionID, field string) error {
	if err := requireTarget(partitionID, field); err != nil {
		return err
	}
	return prtSrv.partitionAuthz.authorizePartition(ctx, permission, partitionID)
}

func (prtSrv *TenancyServer) authorizeOnAccess(ctx context.Context, permission, accessID string) error {
	if err := requireTarget(accessID, "access_id"); err != nil {
		return err
	}
	access, err := prtSrv.AccessRepo.GetByID(authorityLookup(ctx), accessID)
	if err != nil {
		return prtSrv.partitionAuthz.missing(ctx, permission, accessID, err)
	}
	return prtSrv.partitionAuthz.authorizePartition(ctx, permission, access.PartitionID)
}

// authorizeAccessRoleGrant authorises attaching a partition role to an
// access record: permission_grant on the access's partition, and the role
// must be one of that same partition's roles. A role defined elsewhere is
// refused with PermissionDenied: its name would otherwise be granted on the
// access's partition, so the caller would choose the role from a partition it
// may not hold authority over. NotFound would also do, but the role does
// exist; denying names the actual problem without revealing more, since the
// caller supplied both ids.
func (prtSrv *TenancyServer) authorizeAccessRoleGrant(ctx context.Context, accessID, partitionRoleID string) error {
	if err := requireTarget(accessID, "access_id"); err != nil {
		return err
	}
	if err := requireTarget(partitionRoleID, "partition_role_id"); err != nil {
		return err
	}
	lookup := authorityLookup(ctx)
	access, err := prtSrv.AccessRepo.GetByID(lookup, accessID)
	if err != nil {
		return prtSrv.partitionAuthz.missing(ctx, authz.PermissionPermissionGrant, accessID, err)
	}
	if err = prtSrv.partitionAuthz.authorizePartition(ctx, authz.PermissionPermissionGrant, access.PartitionID); err != nil {
		return err
	}
	role, err := prtSrv.PartitionRoleRepo.GetByID(lookup, partitionRoleID)
	if err != nil {
		return prtSrv.partitionAuthz.missing(ctx, authz.PermissionPermissionGrant, partitionRoleID, err)
	}
	if role.PartitionID != access.PartitionID || role.TenantID != access.TenantID {
		return prtSrv.partitionAuthz.denied(ctx, authz.PermissionPermissionGrant, access.TenantID, access.PartitionID)
	}
	return nil
}

func (prtSrv *TenancyServer) authorizeOnAccessRole(ctx context.Context, permission, accessRoleID string) error {
	if err := requireTarget(accessRoleID, "id"); err != nil {
		return err
	}
	accessRole, err := prtSrv.AccessRoleRepo.GetByID(authorityLookup(ctx), accessRoleID)
	if err != nil {
		return prtSrv.partitionAuthz.missing(ctx, permission, accessRoleID, err)
	}
	return prtSrv.authorizeOnAccess(ctx, permission, accessRole.AccessID)
}

func (prtSrv *TenancyServer) authorizeOnPage(ctx context.Context, permission, pageID string) error {
	if err := requireTarget(pageID, "id"); err != nil {
		return err
	}
	page, err := prtSrv.PageRepo.GetByID(authorityLookup(ctx), pageID)
	if err != nil {
		return prtSrv.partitionAuthz.missing(ctx, permission, pageID, err)
	}
	return prtSrv.partitionAuthz.authorizePartition(ctx, permission, page.PartitionID)
}

func (prtSrv *TenancyServer) authorizeOnTenant(ctx context.Context, permission, tenantID string) error {
	if err := requireTarget(tenantID, "id"); err != nil {
		return err
	}
	return prtSrv.partitionAuthz.authorizeTenant(ctx, permission, tenantID)
}

// authorizeOnClient resolves an OAuth client by id or client_id.
func (prtSrv *TenancyServer) authorizeOnClient(ctx context.Context, permission, id, clientID string) error {
	lookup := authorityLookup(ctx)
	switch {
	case id != "":
		client, err := prtSrv.ClientRepo.GetByID(lookup, id)
		if err != nil {
			return prtSrv.partitionAuthz.missing(ctx, permission, id, err)
		}
		return prtSrv.partitionAuthz.authorizePartition(ctx, permission, client.PartitionID)
	case clientID != "":
		client, err := prtSrv.ClientRepo.GetByClientID(lookup, clientID)
		if err != nil {
			return prtSrv.partitionAuthz.missing(ctx, permission, clientID, err)
		}
		return prtSrv.partitionAuthz.authorizePartition(ctx, permission, client.PartitionID)
	default:
		return requireTarget("", "id or client_id")
	}
}

// authorizeOnServiceAccount resolves a service account by id or client_id.
func (prtSrv *TenancyServer) authorizeOnServiceAccount(ctx context.Context, permission, id, clientID string) error {
	lookup := authorityLookup(ctx)
	switch {
	case id != "":
		serviceAccount, err := prtSrv.ServiceAccountRepo.GetByID(lookup, id)
		if err != nil {
			return prtSrv.partitionAuthz.missing(ctx, permission, id, err)
		}
		return prtSrv.partitionAuthz.authorizePartition(ctx, permission, serviceAccount.PartitionID)
	case clientID != "":
		serviceAccount, err := prtSrv.ServiceAccountRepo.GetByClientID(lookup, clientID)
		if err != nil {
			return prtSrv.partitionAuthz.missing(ctx, permission, clientID, err)
		}
		return prtSrv.partitionAuthz.authorizePartition(ctx, permission, serviceAccount.PartitionID)
	default:
		return requireTarget("", "id or client_id")
	}
}
