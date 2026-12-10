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

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/pitabwire/frame/v3/events"
)

// The list RPCs stream through generated stream types that tests cannot
// build; these return what each would stream, with the RPC's error mapping.

func ListAccessForTest(s *TenancyServer, ctx context.Context, req *tenancyv1.ListAccessRequest) ([]*tenancyv1.AccessObject, error) {
	response, err := s.listAccess(ctx, req)
	return response, s.toAPIError(err)
}

func ListAccessRoleForTest(
	s *TenancyServer, ctx context.Context, req *tenancyv1.ListAccessRoleRequest,
) (*tenancyv1.ListAccessRoleResponse, error) {
	response, err := s.listAccessRole(ctx, req)
	return response, s.toAPIError(err)
}

func ListPartitionForTest(
	s *TenancyServer, ctx context.Context, req *tenancyv1.ListPartitionRequest,
) ([]*tenancyv1.PartitionObject, error) {
	response, err := s.listPartition(ctx, req)
	return response, s.toAPIError(err)
}

func ListPageForTest(s *TenancyServer, ctx context.Context, req *tenancyv1.ListPageRequest) ([]*tenancyv1.PageObject, error) {
	response, err := s.listPage(ctx, req)
	return response, s.toAPIError(err)
}

func ListTenantForTest(s *TenancyServer, ctx context.Context, req *tenancyv1.ListTenantRequest) ([]*tenancyv1.TenantObject, error) {
	response, err := s.listTenant(ctx, req)
	return response, s.toAPIError(err)
}

// NewAuthContractServerForTest serves the v2 RPCs over a supplied business
// layer (tests use one backed by a fake profile directory).
func NewAuthContractServerForTest(parent *TenancyServer, businessLayer business.AuthContractBusiness) *AuthContractServer {
	return &AuthContractServer{business: businessLayer, parent: parent}
}

// WithEventsManagerForTest returns a copy of s that emits through m.
func WithEventsManagerForTest(s *TenancyServer, m events.Manager) *TenancyServer {
	c := *s
	c.eventsMan = m
	return &c
}
