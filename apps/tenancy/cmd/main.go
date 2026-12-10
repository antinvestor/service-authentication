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

package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/antinvestor/common/v3/servicecatalog"

	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v1/tenancyv1connect"
	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v2/tenancyv2connect"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	tenancyv2 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v2"
	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connecthttp"
	"github.com/antinvestor/common/audit"
	"github.com/antinvestor/common/v3"
	"github.com/antinvestor/common/v3/connection"
	"github.com/antinvestor/common/v3/permissions"
	aconfig "github.com/antinvestor/service-authentication/apps/tenancy/config"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/handlers"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/antinvestor/service-authentication/pkg/hydraadmin"
	"github.com/pitabwire/frame/v3"
	"github.com/pitabwire/frame/v3/config"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/security/authorizer"
	connectInterceptors "github.com/pitabwire/frame/v3/security/interceptors/connect"
	securityhttp "github.com/pitabwire/frame/v3/security/interceptors/httptor"
	"github.com/pitabwire/frame/v3/setup"
	"github.com/pitabwire/util"
)

func main() {
	ctx := context.Background()

	// Migration/setup jobs must not depend on OIDC discovery or peer service
	// clients (profile requires a token endpoint). Load env-only first; full
	// OIDC is loaded below for the runtime path.
	cfg, err := config.FromEnv[aconfig.TenancyConfig]()
	if err != nil {
		util.Log(ctx).WithError(err).Fatal("could not process configs")
		return
	}

	if cfg.Name() == "" {
		cfg.ServiceName = "service_tenancy"
	}

	ctx, svc := frame.NewServiceWithContext(ctx, frame.WithConfig(&cfg), frame.WithDatastore())
	sm := svc.SecurityManager()
	// Tuple mutations must be serialised across every tenancy process — Keto
	// has no uniqueness constraint and Frame's read-then-insert WriteTuples
	// duplicates tuples under concurrent writers. See authz.SerialisedAuthorizer.
	auth := authz.SerialisedAuthorizer(ctx, svc)

	// Setup plan (migrate + bootstrap) must run without profile/Hydra clients.
	// NewTenancyServer accepts a nil profile client for repo/bootstrap wiring.
	setupPartSrv := handlers.NewTenancyServer(ctx, svc, nil)
	svc.Setup().RegisterFunc(setup.NameMigrate, func(ctx context.Context) error {
		return repository.Migrate(ctx, svc.DatastoreManager(), cfg.GetDatabaseMigrationPath())
	})
	// Setup Job only (migrate → bootstrap → …). Never on runtime cold start.
	// Bootstrap: register tenancy's own service_tenancy manifest locally (it is
	// the registration target, so it never publishes to itself), root tuples,
	// service-bot Plane-1 access, then materialise pending SA policies.
	svc.Setup().RegisterFunc(setup.NameBootstrap, func(ctx context.Context) error {
		accessGrants, grantsErr := business.ParseAccessGrants(cfg.AccessBootstrapGrants)
		if grantsErr != nil {
			return grantsErr
		}
		return business.RunSetupBootstrap(ctx, business.SetupBootstrapDeps{
			Registry: business.PermissionRegistryDeps{
				ServiceNamespaceRepo: setupPartSrv.ServiceNamespaceRepo,
				ServiceAccountRepo:   setupPartSrv.ServiceAccountRepo,
				PolicyRepo:           setupPartSrv.AuthorizationPolicyRepo,
				PartitionRepo:        setupPartSrv.PartitionRepo,
				AccessRepo:           setupPartSrv.AccessRepo,
				AccessRoleRepo:       setupPartSrv.AccessRoleRepo,
				PartitionRoleRepo:    setupPartSrv.PartitionRoleRepo,
				EventsManager:        svc.EventsManager(),
				Authorizer:           auth,
			},
			AuthContractRepo:      setupPartSrv.AuthContractRepo,
			PermissionDescriptors: business.TenancyPermissionDescriptors(),
			AccessGrants:          accessGrants,
			// No events manager: the setup queue is not running, the bootstrap
			// syncs each granted access's tuples itself.
			Access: business.NewAccessBusiness(svc, nil, setupPartSrv.AccessRepo, setupPartSrv.AccessRoleRepo,
				setupPartSrv.PartitionRepo, setupPartSrv.PartitionRoleRepo, setupPartSrv.ServiceNamespaceRepo),
			Profiles:        setupContactLookup(ctx, &cfg, accessGrants),
			AllowRootGrants: cfg.AccessBootstrapAllowRoot,
		})
	})

	if frame.ShouldRunSetup(&cfg) {
		// Tenancy is the permission registration target: its own manifest is
		// registered in-process by the bootstrap step, not via
		// frame.WithPermissionRegistration (an HTTP call to itself).
		svc.Init(ctx)
		if setupErr := svc.RunSetupForProcess(ctx, &cfg); setupErr != nil {
			util.Log(ctx).WithError(setupErr).Fatal("setup plan failed")
		}
		util.Log(ctx).Info("setup plan complete — exiting")
		return
	}

	if err = cfg.LoadOauth2Config(ctx); err != nil {
		util.Log(ctx).WithError(err).Fatal("could not load oauth2/oidc config")
		return
	}

	// Hydra admin: no service OAuth2 (bootstrap circularity). On Cloud Run the
	// admin surface is IAM-authenticated HTTPS — hydraadmin attaches a Google
	// ID token for roles/run.invoker. Cluster http:// URIs stay plain.
	hydraClient := hydraadmin.NewManager(ctx, cfg.GetOauth2ServiceAdminURI())

	profileCli, err := connection.NewServiceClient(ctx, &cfg, common.ServiceTarget{
		Endpoint:              cfg.ProfileServiceURI,
		WorkloadAPITargetPath: cfg.ProfileServiceWorkloadAPITargetPath,
		ServiceID:             servicecatalog.ServiceProfile,
	}, profilev1connect.NewProfileServiceClient)
	if err != nil {
		util.Log(ctx).WithError(err).Fatal("could not setup profile service client")
	}

	partSrv := handlers.NewTenancyServer(ctx, svc, profileCli)
	authContractSrv, err := handlers.NewAuthContractServer(partSrv, cfg.GetOauth2AudienceBaseURL())
	if err != nil {
		util.Log(ctx).WithError(err).Fatal("could not setup tenancy v2 auth contract service")
	}
	policySync := events.NewAuthzServiceAccountSyncEventHandler(
		partSrv.ServiceAccountRepo,
		partSrv.PartitionRepo,
		partSrv.AuthorizationPolicyRepo,
		partSrv.ServiceNamespaceRepo,
		partSrv.AuthContractRepo,
		svc.EventsManager(),
		auth,
	)

	// Runtime: fast start — no setup steps, no permission registration.
	connectHandler := setupConnectServer(ctx, sm, partSrv, authContractSrv, auditInterceptor(ctx, &cfg))
	serviceOptions := []frame.Option{
		frame.WithHTTPHandler(connectHandler),
		frame.WithRegisterEvents(
			events.NewClientSynchronizationEventHandler(
				ctx,
				&cfg,
				hydraClient,
				partSrv.ClientRepo,
				partSrv.OAuthRecipientRepo,
				partSrv.ServiceAccountRepo,
				partSrv.AdminManifestRepo,
			),
			events.NewAuthzPartitionSyncEventHandler(
				partSrv.PartitionRepo,
				partSrv.ServiceNamespaceRepo,
				partSrv.AuthorizationPolicyRepo,
				svc.EventsManager(),
				auth,
			),
			policySync,
			events.NewAuthzAccessSyncEventHandler(partSrv.AccessRepo, partSrv.AccessRoleRepo, partSrv.PartitionRoleRepo, partSrv.ServiceNamespaceRepo, auth),
			events.NewTupleWriteEventHandler(auth),
			events.NewTupleDeleteEventHandler(auth),
			events.NewPartitionUpdatedEventHandler(),
			business.NewServiceAccountProfileAuditEventHandler(
				partSrv.ServiceAccountRepo,
				partSrv.ClientRepo,
				business.NewProfileServiceTypeLookup(profileCli),
			),
		),
	}

	// Runtime: serve traffic only. Bot bootstrap + SA policy reconcile run in the
	// setup Job (NameBootstrap), not on every cold start.
	svc.Init(ctx, serviceOptions...)

	err = svc.Run(ctx, "")
	if err != nil {
		log := util.Log(ctx).WithError(err)

		if errors.Is(err, context.Canceled) {
			log.Error("server stopping")
		} else {
			log.Fatal("server stopping with error")
		}
	}
}

// setupContactLookup builds the profile client the access bootstrap needs to
// resolve contact grants. The setup Job otherwise needs neither OIDC nor
// profile, so it is built only when a grant names a contact; when it cannot
// be built those grants are reported unresolved instead of failing setup.
func setupContactLookup(
	ctx context.Context,
	cfg *aconfig.TenancyConfig,
	grants []business.AccessGrant,
) business.ProfileContactLookup {
	if !business.AccessGrantsNeedContactLookup(grants) {
		return nil
	}
	log := util.Log(ctx).WithField("component", "access_bootstrap")
	if err := cfg.LoadOauth2Config(ctx); err != nil {
		log.WithError(err).Warn("access bootstrap: oauth2 config unavailable, contact grants stay unresolved")
		return nil
	}
	profileCli, err := connection.NewServiceClient(ctx, cfg, common.ServiceTarget{
		Endpoint:              cfg.ProfileServiceURI,
		WorkloadAPITargetPath: cfg.ProfileServiceWorkloadAPITargetPath,
		ServiceID:             servicecatalog.ServiceProfile,
	}, profilev1connect.NewProfileServiceClient)
	if err != nil {
		log.WithError(err).Warn("access bootstrap: profile client unavailable, contact grants stay unresolved")
		return nil
	}
	return business.NewProfileServiceContactLookup(profileCli)
}

// auditServiceName is the service_name claim of the tenancy service account;
// the audit service accepts entries only under the producer's own name.
const auditServiceName = "service_tenancy"

// auditInterceptor records every mutating RPC a person makes. Without
// AUDIT_SERVICE_URI, or when the client cannot be built, entries go to the
// structured log only; startup never fails on audit.
func auditInterceptor(ctx context.Context, cfg *aconfig.TenancyConfig) connect.ServerInterceptor {
	log := util.Log(ctx).WithField("component", "audit")
	if cfg.AuditServiceURI == "" {
		log.Warn("AUDIT_SERVICE_URI is not set: audit entries are logged only")
		return audit.NewInterceptor(auditServiceName, nil)
	}
	auditCli, err := audit.NewServiceClient(ctx, cfg, common.ServiceTarget{
		Endpoint:  cfg.AuditServiceURI,
		ServiceID: servicecatalog.ServiceAudit,
	})
	if err != nil {
		log.WithError(err).Warn("audit client unavailable: audit entries are logged only")
		return audit.NewInterceptor(auditServiceName, nil)
	}
	return audit.NewInterceptor(auditServiceName, auditCli)
}

// setupConnectServer initialises and configures the connect server.
func setupConnectServer(
	ctx context.Context,
	sm security.Manager,
	implementation *handlers.TenancyServer,
	authContractImplementation *handlers.AuthContractServer,
	auditor connect.ServerInterceptor,
) http.Handler {

	authenticator := sm.GetAuthenticator(ctx)
	auth := sm.GetAuthorizer(ctx)
	tenancyAccessChecker := authorizer.NewTenancyAccessChecker(auth, authz.NamespaceTenancyAccess)

	tenancyAccessInterceptor := connectInterceptors.NewTenancyAccessInterceptor(tenancyAccessChecker)

	sd := tenancyv1.File_tenancy_v1_tenancy_proto.Services().ByName("TenancyService")
	// Partition-mutating RPCs are authorised on their target partition by the
	// handlers instead of on the caller's own tenancy path.
	procMap := handlers.FunctionAccessProcedures(permissions.BuildProcedureMap(sd))
	svcPerms := permissions.ForService(sd)
	functionChecker := authorizer.NewFunctionChecker(auth, svcPerms.Namespace)
	functionAccessInterceptor := connectInterceptors.NewFunctionAccessInterceptor(functionChecker, procMap)

	// The auditor runs after authentication and before the authorisation
	// interceptors, so refused writes are recorded too.
	defaultInterceptorList, err := connectInterceptors.DefaultList(ctx, authenticator,
		auditor, tenancyAccessInterceptor, functionAccessInterceptor)
	if err != nil {
		util.Log(ctx).WithError(err).Fatal("failed to create default interceptors")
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
		auditor,
		tenancyAccessInterceptor,
		v2FunctionInterceptor,
	)
	if err != nil {
		util.Log(ctx).WithError(err).Fatal("failed to create tenancy v2 interceptors")
	}
	v2Server := connect.NewServer(v2Interceptors...)
	tenancyv2connect.RegisterAuthContractServiceHandler(v2Server, authContractImplementation)

	publicRestHandler := securityhttp.AuthenticationMiddleware(
		securityhttp.TenancyAccessMiddleware(implementation.NewSecureRouterV1(), tenancyAccessChecker),
		authenticator)

	mux := http.NewServeMux()
	connecthttp.Mount(mux, v2Server)
	connecthttp.Mount(mux, server)
	mux.Handle("/public/", http.StripPrefix("/public", publicRestHandler))

	mux.Handle("/_internal/sync/clients", implementation.NewInternalSyncHandler())
	mux.Handle(handlers.ServiceAccountProfileAuditPath, implementation.NewServiceAccountProfileAuditHandler(authenticator))
	mux.Handle(
		"/_internal/register/permissions",
		securityhttp.AuthenticationMiddleware(implementation.NewPermissionRegistrationHandler(), authenticator),
	)
	mux.Handle(
		handlers.AdminRegistrationPath,
		securityhttp.AuthenticationMiddleware(implementation.NewAdminRegistrationHandler(), authenticator),
	)

	return mux
}
