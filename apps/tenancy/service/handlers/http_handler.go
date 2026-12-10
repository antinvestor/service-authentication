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
	"net/http"
	"slices"

	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v1/tenancyv1connect"
	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v2/tenancyv2connect"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	tenancyv2 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v2"
	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/antinvestor/common/v3/permissions"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/security/authorizer"
	connectInterceptors "github.com/pitabwire/frame/v3/security/interceptors/connect"
	securityhttp "github.com/pitabwire/frame/v3/security/interceptors/httptor"
)

// NewHTTPHandler builds tenancy's HTTP surface: the v1 and v2 Connect
// services behind their interceptor chains (authentication, validation,
// tenancy access, function access), the public REST router and the internal
// endpoints. main serves it; tests serve the same chain. auditor, when not
// nil, records mutating RPCs; it runs after authentication and before the
// authorisation interceptors, so refused writes are recorded too.
func NewHTTPHandler(
	ctx context.Context,
	authenticator security.Authenticator,
	auth security.Authorizer,
	implementation *TenancyServer,
	authContractImplementation *AuthContractServer,
	auditor connect.ServerInterceptor,
) (http.Handler, error) {
	var audited []connect.ServerInterceptor
	if auditor != nil {
		audited = append(audited, auditor)
	}

	tenancyAccessChecker := authorizer.NewTenancyAccessChecker(auth, authz.NamespaceTenancyAccess)

	tenancyAccessInterceptor := connectInterceptors.NewTenancyAccessInterceptor(tenancyAccessChecker)

	sd := tenancyv1.File_tenancy_v1_tenancy_proto.Services().ByName("TenancyService")
	// Partition-mutating RPCs are authorised on their target partition by the
	// handlers instead of on the caller's own tenancy path.
	procMap := FunctionAccessProcedures(permissions.BuildProcedureMap(sd))
	svcPerms := permissions.ForService(sd)
	functionChecker := authorizer.NewFunctionChecker(auth, svcPerms.Namespace)
	functionAccessInterceptor := connectInterceptors.NewFunctionAccessInterceptor(functionChecker, procMap)

	defaultInterceptorList, err := connectInterceptors.DefaultList(ctx, authenticator,
		append(slices.Clone(audited), tenancyAccessInterceptor, functionAccessInterceptor)...)
	if err != nil {
		return nil, fmt.Errorf("create default interceptors: %w", err)
	}

	server := connect.NewServer(defaultInterceptorList...)
	tenancyv1connect.RegisterTenancyServiceHandler(server, implementation)

	v2ServiceDescriptor := tenancyv2.File_tenancy_v2_auth_contract_proto.Services().ByName("AuthContractService")
	v2ProcedureMap := permissions.BuildProcedureMap(v2ServiceDescriptor)
	v2ServicePermissions := permissions.ForService(v2ServiceDescriptor)
	v2FunctionChecker := authorizer.NewFunctionChecker(auth, v2ServicePermissions.Namespace)
	v2FunctionInterceptor := connectInterceptors.NewFunctionAccessInterceptor(v2FunctionChecker, v2ProcedureMap)
	v2Interceptors, err := connectInterceptors.DefaultList(
		ctx,
		authenticator,
		append(slices.Clone(audited), tenancyAccessInterceptor, v2FunctionInterceptor)...,
	)
	if err != nil {
		return nil, fmt.Errorf("create tenancy v2 interceptors: %w", err)
	}
	v2Server := connect.NewServer(v2Interceptors...)
	tenancyv2connect.RegisterAuthContractServiceHandler(v2Server, authContractImplementation)

	// The public router serves only platform-wide system routes: refuse any
	// other caller before the tenancy access check, whose self-heal would
	// otherwise write a #service tuple for the tenancy the caller names.
	publicRestHandler := securityhttp.AuthenticationMiddleware(
		requirePlatformCaller(
			securityhttp.TenancyAccessMiddleware(implementation.NewSecureRouterV1(), tenancyAccessChecker)),
		authenticator)

	mux := http.NewServeMux()
	connecthttp.Mount(mux, v2Server)
	connecthttp.Mount(mux, server)
	mux.Handle("/public/", http.StripPrefix("/public", publicRestHandler))

	mux.Handle("/_internal/sync/clients", implementation.NewInternalSyncHandler())
	mux.Handle(ServiceAccountProfileAuditPath, implementation.NewServiceAccountProfileAuditHandler(authenticator))
	mux.Handle(
		"/_internal/register/permissions",
		securityhttp.AuthenticationMiddleware(implementation.NewPermissionRegistrationHandler(), authenticator),
	)
	mux.Handle(
		AdminRegistrationPath,
		securityhttp.AuthenticationMiddleware(implementation.NewAdminRegistrationHandler(), authenticator),
	)

	return mux, nil
}
