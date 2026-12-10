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

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"

	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v1/tenancyv1connect"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
)

func (prtSrv *TenancyServer) GetTenant(
	ctx context.Context,
	req *tenancyv1.GetTenantRequest) (*tenancyv1.GetTenantResponse, error) {
	if err := prtSrv.authorizeOnTenant(ctx, authz.PermissionTenantView, req.GetId()); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	ctx = authorizedScope(ctx)
	tenant, err := prtSrv.TenantBusiness.GetTenant(ctx, req.GetId())
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	return &tenancyv1.GetTenantResponse{Data: tenant}, nil
}

func (prtSrv *TenancyServer) ListTenant(
	ctx context.Context,
	req *tenancyv1.ListTenantRequest,
	stream tenancyv1connect.TenancyServiceListTenantServerStream,
) error {
	response, err := prtSrv.listTenant(ctx, req)
	if err != nil {
		return prtSrv.toAPIError(err)
	}
	return stream.Send(&tenancyv1.ListTenantResponse{Data: response})
}

// listTenant authorises and loads what ListTenant streams.
func (prtSrv *TenancyServer) listTenant(
	ctx context.Context,
	req *tenancyv1.ListTenantRequest,
) ([]*tenancyv1.TenantObject, error) {
	tenants, err := prtSrv.TenantBusiness.ListTenant(ctx, req)
	if err != nil {
		return nil, err
	}
	filter, err := prtSrv.partitionAuthz.filter(ctx, authz.PermissionTenantView)
	if err != nil {
		return nil, err
	}
	visible := make([]*tenancyv1.TenantObject, 0, len(tenants))
	for _, tenant := range tenants {
		allowed, allowErr := filter.allowsTenant(ctx, tenant.GetId())
		if allowErr != nil {
			return nil, allowErr
		}
		if allowed {
			visible = append(visible, tenant)
		}
	}
	return visible, nil
}

func (prtSrv *TenancyServer) CreateTenant(
	ctx context.Context,
	req *tenancyv1.CreateTenantRequest,
) (*tenancyv1.CreateTenantResponse, error) {
	// A new tenant has no partition to hold authority over it yet: only
	// platform authority may create one.
	if err := prtSrv.partitionAuthz.authorizePath(ctx, authz.PermissionTenantManage, "", ""); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	tenant, err := prtSrv.TenantBusiness.CreateTenant(ctx, req)
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	return &tenancyv1.CreateTenantResponse{Data: tenant}, nil
}

func (prtSrv *TenancyServer) RemoveTenant(
	ctx context.Context,
	req *tenancyv1.RemoveTenantRequest,
) (*tenancyv1.RemoveTenantResponse, error) {
	if err := prtSrv.authorizeOnTenant(ctx, authz.PermissionTenantManage, req.GetId()); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	ctx = authorizedScope(ctx)
	err := prtSrv.TenantBusiness.RemoveTenant(ctx, req.GetId())
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	return &tenancyv1.RemoveTenantResponse{Succeeded: true}, nil
}

func (prtSrv *TenancyServer) UpdateTenant(
	ctx context.Context,
	req *tenancyv1.UpdateTenantRequest,
) (*tenancyv1.UpdateTenantResponse, error) {
	if err := prtSrv.authorizeOnTenant(ctx, authz.PermissionTenantManage, req.GetId()); err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	ctx = authorizedScope(ctx)
	tenant, err := prtSrv.TenantBusiness.UpdateTenant(ctx, req)
	if err != nil {
		return nil, prtSrv.toAPIError(err)
	}
	return &tenancyv1.UpdateTenantResponse{Data: tenant}, nil
}
