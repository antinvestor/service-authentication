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

package tests

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/antinvestor/common/v3/servicecatalog"

	"buf.build/gen/go/antinvestor/device/connectrpc/go/v2/device/v1/devicev1connect"
	"buf.build/gen/go/antinvestor/notification/connectrpc/go/v2/notification/v1/notificationv1connect"
	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v1/tenancyv1connect"
	"buf.build/gen/go/antinvestor/tenancy/connectrpc/go/v2/tenancy/v2/tenancyv2connect"
	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"github.com/antinvestor/common/v3"
	commonconnection "github.com/antinvestor/common/v3/connection"
	aconfig "github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/antinvestor/service-authentication/apps/default/service/handlers"
	"github.com/antinvestor/service-authentication/apps/default/service/repository"
	internaltests "github.com/antinvestor/service-authentication/pkg/tests"
	hydraclientgo "github.com/ory/hydra-client-go/v25"
	"github.com/pitabwire/frame/v3"
	"github.com/pitabwire/frame/v3/cache"
	"github.com/pitabwire/frame/v3/config"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/datastore"
	"github.com/pitabwire/frame/v3/datastore/pool"
	"github.com/pitabwire/frame/v3/frametests"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/frame/v3/frametests/deps/testpostgres"
	"github.com/pitabwire/frame/v3/frametests/rlstest"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"google.golang.org/protobuf/types/known/structpb"
)

type DepsBuilder struct {
	LoginRepo            repository.LoginRepository
	LoginEventRepo       repository.LoginEventRepository
	ExternalIdentityRepo repository.ExternalIdentityRepository
	FedCMRevocationRepo  *repository.FedCMRevocationRepository
	// DBPool is the service database, for tests that check stored rows.
	DBPool pool.Pool

	ProfileCli      profilev1connect.ProfileServiceClient
	DeviceCli       devicev1connect.DeviceServiceClient
	PartitionCli    tenancyv1connect.TenancyServiceClient
	AuthContractCli tenancyv2connect.AuthContractServiceClient
	NotificationCli notificationv1connect.NotificationServiceClient
}

func BuildRepos(ctx context.Context, svc *frame.Service) (*DepsBuilder, error) {
	dbPool := svc.DatastoreManager().GetPool(ctx, datastore.DefaultPoolName)
	workMan := svc.WorkManager()
	cfg, _ := svc.Config().(*aconfig.AuthenticationConfig)

	depBuilder := &DepsBuilder{
		LoginRepo:            repository.NewLoginRepository(ctx, dbPool, workMan),
		LoginEventRepo:       repository.NewLoginEventRepository(ctx, dbPool, workMan),
		ExternalIdentityRepo: repository.NewExternalIdentityRepository(ctx, dbPool, workMan),
		FedCMRevocationRepo:  repository.NewFedCMRevocationRepository(dbPool),
		DBPool:               dbPool,
	}

	var err error

	depBuilder.PartitionCli, err = setupPartitionClient(ctx, cfg)
	if err != nil {
		return nil, err
	}
	depBuilder.AuthContractCli, err = setupAuthContractClient(ctx, cfg)
	if err != nil {
		return nil, err
	}
	depBuilder.NotificationCli, err = setupNotificationClient(ctx, cfg)
	if err != nil {
		return nil, err
	}

	depBuilder.ProfileCli, err = setupProfileClient(ctx, cfg)
	if err != nil {
		return nil, err
	}

	depBuilder.DeviceCli, err = setupDeviceClient(ctx, cfg)
	if err != nil {
		return nil, err
	}

	return depBuilder, nil
}

type BaseTestSuite struct {
	internaltests.BaseTestSuite

	FreeAuthPort string
	handler      *handlers.AuthServer
}

type hydraServiceClientSeed struct {
	ClientID   string
	ClientName string
	Secret     string
	Audience   []string
	ProfileID  string
}

func (bs *BaseTestSuite) ServerUrl() string {
	return fmt.Sprintf("http://127.0.0.1:%s", bs.FreeAuthPort)
}

// Handler returns the main AuthServer handler created in SetupSuite.
// Use this when you need to query the same database that the HTTP handlers use.
func (bs *BaseTestSuite) Handler() *handlers.AuthServer {
	return bs.handler
}

// HydraConfigFor is the test Hydra configuration for an auth server at
// loginURL. Login, consent and logout go to its pages, and token
// enrichment to its webhook, through testcontainers' SSHD bridge
// (host.testcontainers.internal). As in production, the access token's
// extras are mirrored under "ext": auth_time and service_account_id are
// read from there.
func HydraConfigFor(loginURL string) string {
	dockerLoginURL := strings.Replace(loginURL, "127.0.0.1", testcontainers.HostInternal, 1)
	config := strings.Replace(internaltests.HydraConfiguration, "http://127.0.0.1:3000/", dockerLoginURL+"/s/", 3)
	config = strings.Replace(config, "http://127.0.0.1:3000/", dockerLoginURL+"/", 2)
	return strings.Replace(config, "mirror_top_level_claims: false", "mirror_top_level_claims: true", 1)
}

func initResources(_ context.Context, loginUrl string, authPort int) []definition.TestResource {
	pg := testpostgres.NewWithOpts("service_authentication",
		definition.WithUserName("ant"), definition.WithCredential("s3cr3t"),
		definition.WithEnableLogging(false), definition.WithUseHostMode(false))

	localHydraConfig := HydraConfigFor(loginUrl)

	hydra := internaltests.NewHydra(
		localHydraConfig, []int{authPort}, definition.WithDependancies(pg),
		definition.WithEnableLogging(false))

	partitionSvc := internaltests.NewPartitionSvc(
		definition.WithDependancies(pg, hydra),
		definition.WithEnableLogging(false),
		definition.WithUseHostMode(true),
	)
	notificationsSvc := internaltests.NewNotificationSvc(
		definition.WithDependancies(pg, hydra),
		definition.WithEnableLogging(false),
		definition.WithUseHostMode(true),
	)
	profileSvc := internaltests.NewProfile(
		definition.WithDependancies(pg, hydra, notificationsSvc),
		definition.WithEnableLogging(false),
		definition.WithUseHostMode(true),
	)

	deviceSvc := internaltests.NewDevice(
		definition.WithDependancies(pg, hydra),
		definition.WithEnableLogging(false),
		definition.WithUseHostMode(true),
	)

	resources := []definition.TestResource{pg, hydra, partitionSvc, notificationsSvc, profileSvc, deviceSvc}
	return resources
}

func (bs *BaseTestSuite) TearDownSuite() {
	bs.BaseTestSuite.TearDownSuite()
}

func (bs *BaseTestSuite) SetupSuite() {

	// Only set the default InitResourceFunc if the subclass hasn't already
	// provided a custom one (e.g. FedCMFlowSuite which needs to inject env vars
	// and use a custom Hydra configuration before resources start).
	if bs.InitResourceFunc == nil {
		bs.InitResourceFunc = func(ctx context.Context) []definition.TestResource {

			freePort, _ := frametests.GetFreePort(ctx)
			bs.FreeAuthPort = strconv.Itoa(freePort)

			loginUrl := fmt.Sprintf("http://127.0.0.1:%s", bs.FreeAuthPort)
			return initResources(ctx, loginUrl, freePort)
		}
	}
	bs.BaseTestSuite.SetupSuite()

	_, bs.handler, _ = bs.CreateService(bs.T(), definition.NewDependancyOption("default", "default", bs.Resources()))
}

func (bs *BaseTestSuite) CreateService(
	t *testing.T,
	depOpts *definition.DependencyOption,
) (context.Context, *handlers.AuthServer, *DepsBuilder) {

	var databaseDR definition.DependancyConn
	var hydraDR definition.DependancyConn
	var profileDR definition.DependancyConn
	var deviceDR definition.DependancyConn
	var partitionDR definition.DependancyConn
	var notificationDR definition.DependancyConn
	for _, res := range bs.Resources() {
		switch res.Name() {
		case testpostgres.PostgresqlDBImage:
			databaseDR = res
		case internaltests.ProfileImage:
			profileDR = res
		case internaltests.DeviceImage:
			deviceDR = res
		case internaltests.PartitionImage:
			partitionDR = res
		case internaltests.NotificationImage:
			notificationDR = res
		case internaltests.HydraImage:
			hydraDR = res
		}
	}

	ctx := t.Context()
	testDS, cleanup, err0 := databaseDR.GetRandomisedDS(ctx, depOpts.Prefix())
	require.NoError(t, err0)
	t.Cleanup(func() {
		cleanup(ctx)
	})

	hydraPort, err := hydraDR.PortMapping(ctx, "4444/tcp")
	require.NoError(t, err)

	oauth2ServiceURI, err := hydraDR.GetDS(ctx).ChangePort(hydraPort)
	require.NoError(t, err)

	// Inject JWKS data before OIDC discovery so LoadWithOIDC skips the
	// remote JWKS fetch entirely and sticks to the host-mapped Hydra URL.
	jwksData, err := internaltests.FetchJWKS(ctx, hydraPort)
	require.NoError(t, err)
	t.Setenv("OAUTH2_WELL_KNOWN_JWK_DATA", jwksData)
	t.Setenv("OAUTH2_SERVICE_URI", oauth2ServiceURI.String())
	t.Setenv("OAUTH2_RESOURCE_AUDIENCE", "https://api.example.test/authentication")
	t.Setenv("OAUTH2_AUDIENCE_BASE_URL", "https://api.example.test")
	t.Setenv("SERVICE_NAME", "authentication_tests")

	cfg, err := config.LoadWithOIDC[aconfig.AuthenticationConfig](ctx)
	require.NoError(t, err)

	hostTokenEndpoint := fmt.Sprintf("http://127.0.0.1:%s/oauth2/token", hydraPort)
	cfg.SetOIDCValue("token_endpoint", hostTokenEndpoint)

	cfg.LogLevel = "debug"
	cfg.TraceRequests = true
	cfg.DatabaseMigrate = true
	cfg.DatabaseTraceQueries = true
	// Tests do not run Keto; Frame ≥2.0.13 fail-closes when mode is enforced without a read URI.
	cfg.AuthorizationMode = "disabled"
	// cfg.RunServiceSecurely = false
	if bs.handler == nil {
		cfg.HTTPServerPort = bs.FreeAuthPort
	}
	cfg.Oauth2ServiceClientID = "dev_authentication_tests"
	cfg.Oauth2ServiceClientSecret = "vkGiJroO9dAS5eFnuaGy"
	cfg.Oauth2TokenEndpointAuthMethod = common.TokenEndpointAuthMethodClientSecretPost
	cfg.DatabasePrimaryURL = []string{testDS.String()}
	cfg.DatabaseReplicaURL = []string{testDS.String()}

	cfg.TenancyServiceURI = partitionDR.GetDS(ctx).String()
	cfg.ProfileServiceURI = profileDR.GetDS(ctx).String()
	cfg.DeviceServiceURI = deviceDR.GetDS(ctx).String()
	cfg.NotificationServiceURI = notificationDR.GetDS(ctx).String()
	cfg.Oauth2ServiceURI = oauth2ServiceURI.String()
	cfg.Oauth2ServiceAdminURI = hydraDR.GetDS(ctx).String()
	cfg.Oauth2AudienceBaseURL = "https://api.example.test"
	cfg.Oauth2RequestedAudiences = []string{
		"https://api.example.test/profile",
		"https://api.example.test/tenancy",
		"https://api.example.test/notification",
		"https://api.example.test/devices",
	}
	cfg.Oauth2ResourceAudience = "https://api.example.test/authentication"
	cfg.Oauth2JwtVerifyIssuer = oauth2ServiceURI.String()

	err = ensureHydraServiceClients(ctx, cfg.Oauth2ServiceAdminURI)
	require.NoError(t, err)

	// The postgres testcontainer user is a SUPERUSER which bypasses RLS even
	// with FORCE ROW LEVEL SECURITY, so tenancy isolation would never be
	// exercised. rlstest drops application connections to an unprivileged
	// role after migration so the suite runs with RLS actually enforced.
	require.NoError(t, rlstest.CreateRole(ctx, testDS.String()))
	rlsProv := rlstest.New()

	opts := []frame.Option{frame.WithName("authentication_tests"), frame.WithConfig(&cfg),
		frame.WithTenancyProvider(rlsProv),
		frame.WithDatastore(), frame.WithCache(cfg.CacheName, cache.NewInMemoryCache())}

	// Per-test services never serve HTTP; the suite-level service is the real
	// listener Hydra calls back into, bound on the pre-allocated FreeAuthPort.
	if bs.handler != nil {
		opts = append(opts, frametests.WithNoopDriver())
	} else {
		boundDriver, _ := frametests.WithBoundHTTPTestDriver()
		opts = append(opts, boundDriver)
	}

	ctx, svc := frame.NewServiceWithContext(t.Context(), opts...)

	t.Cleanup(func() {
		svc.Stop(ctx)
	})

	depsBuilder, err := BuildRepos(ctx, svc)
	require.NoError(t, err)

	authServer := handlers.NewAuthServer(ctx, svc.SecurityManager(), &cfg,
		svc.CacheManager(), depsBuilder.LoginRepo, depsBuilder.LoginEventRepo,
		depsBuilder.ExternalIdentityRepo, depsBuilder.ProfileCli, depsBuilder.DeviceCli, depsBuilder.PartitionCli,
		depsBuilder.AuthContractCli, depsBuilder.NotificationCli, nil)
	authServer.UseFedCMSessionMarks(depsBuilder.FedCMRevocationRepo)

	authServiceHandlers := authServer.SetupRouterV1(ctx)

	defaultServer := frame.WithHTTPHandler(authServiceHandlers)
	svc.Init(ctx, defaultServer)

	err = repository.Migrate(ctx, svc.DatastoreManager(), "../../migrations/0001")
	require.NoError(t, err)

	// Migration ran as superuser; grant the restricted role access to the
	// migrated tables, then switch all application queries to it.
	require.NoError(t, rlstest.GrantAll(ctx, testDS.String()))
	rlsProv.Enable()

	// Both drivers return from Run once startups complete (frame v2.0.3+
	// test-driver contract), so startup errors fail the suite right here.
	require.NoError(t, svc.Run(ctx, ""))
	return security.SkipTenancyChecksOnClaims(ctx), authServer, depsBuilder
}

// CreateHydraServiceClient registers a client_credentials client whose
// metadata mirrors what tenancy client sync writes for a service account.
func CreateHydraServiceClient(ctx context.Context, adminURL, clientID, accountType string, metadata map[string]any) error {
	configuration := hydraclientgo.NewConfiguration()
	configuration.HTTPClient = http.DefaultClient
	configuration.Servers = []hydraclientgo.ServerConfiguration{{URL: adminURL}}

	client := hydraclientgo.NewOAuth2Client()
	client.SetClientId(clientID)
	client.SetClientName("sa-" + clientID)
	client.SetClientSecret(util.RandomAlphaNumericString(24))
	client.SetGrantTypes([]string{"client_credentials"})
	client.SetResponseTypes([]string{"token"})
	client.SetScope(accountType + " openid")
	client.SetTokenEndpointAuthMethod(common.TokenEndpointAuthMethodClientSecretPost)
	client.SetMetadata(metadata)

	_, _, err := hydraclientgo.NewAPIClient(configuration).OAuth2API.
		CreateOAuth2Client(ctx).OAuth2Client(*client).Execute()
	return err
}

func ensureHydraServiceClients(ctx context.Context, adminURL string) error {
	configuration := hydraclientgo.NewConfiguration()
	configuration.HTTPClient = http.DefaultClient
	configuration.Servers = []hydraclientgo.ServerConfiguration{{URL: adminURL}}

	apiClient := hydraclientgo.NewAPIClient(configuration)
	seeds := []hydraServiceClientSeed{
		{
			ClientID:   "dev_authentication_tests",
			ClientName: "sa-authentication_tests",
			Secret:     "vkGiJroO9dAS5eFnuaGy",
			Audience: []string{
				"https://api.example.test/profile",
				"https://api.example.test/tenancy",
				"https://api.example.test/notification",
				"https://api.example.test/devices",
			},
			ProfileID: "dev_authentication_tests",
		},
		{
			ClientID:   "dev_service_authentication",
			ClientName: "sa-service_authentication",
			Secret:     "vkGiJroO9dAS5eFnuaGy",
			Audience: []string{
				"https://api.example.test/profile",
				"https://api.example.test/tenancy",
				"https://api.example.test/notification",
				"https://api.example.test/devices",
			},
			ProfileID: "dev_service_authentication",
		},
		{
			ClientID:   "dev_service_profile",
			ClientName: "sa-service_profile",
			Secret:     "hkGiJroO9cDS5eFnuaAV",
			Audience: []string{
				"https://api.example.test/notification",
				"https://api.example.test/tenancy",
				"service_notification",
				"service_tenancy",
			},
			ProfileID: "dev_service_profile",
		},
		{
			ClientID:   "dev_service_tenancy",
			ClientName: "sa-service_tenancy",
			Secret:     "hkGiJroO9cDS5eFnuaAV",
			Audience: []string{
				"https://api.example.test/notification",
				"https://api.example.test/profile",
				"https://api.example.test/authentication",
			},
			ProfileID: "dev_service_tenancy",
		},
		{
			ClientID:   "dev_service_notification",
			ClientName: "sa-service_notification",
			Secret:     "hkGiJroO9cDS5eFnuaAV",
			Audience: []string{
				"https://api.example.test/profile",
				"https://api.example.test/tenancy",
				"https://api.example.test/devices",
				"service_profile",
				"service_tenancy",
				"service_device",
			},
			ProfileID: "dev_service_notification",
		},
		{
			ClientID:   "dev_service_device",
			ClientName: "sa-service_device",
			Secret:     "hkBaJroO9cDGleFnuaAZ",
			Audience: []string{
				"https://api.example.test/notification",
				"https://api.example.test/tenancy",
				"https://api.example.test/profile",
				"https://api.example.test/authentication",
			},
			ProfileID: "dev_service_device",
		},
	}

	for _, seed := range seeds {
		client := hydraclientgo.NewOAuth2Client()
		client.SetClientId(seed.ClientID)
		client.SetClientName(seed.ClientName)
		client.SetClientSecret(seed.Secret)
		client.SetGrantTypes([]string{"client_credentials"})
		client.SetResponseTypes([]string{"token"})
		client.SetScope("internal openid")
		client.SetAudience(seed.Audience)
		client.SetTokenEndpointAuthMethod(common.TokenEndpointAuthMethodClientSecretPost)
		client.SetMetadata(map[string]any{
			"tenant_id":    "c2f4j7au6s7f91uqnojg",
			"partition_id": "c2f4j7au6s7f91uqnokg",
			"profile_id":   seed.ProfileID,
			"type":         "internal",
			// Tenancy client sync writes the service account name here; seeds
			// follow its convention of client name "sa-" + service account name.
			"service_name": strings.TrimPrefix(seed.ClientName, "sa-"),
			// Tenancy client sync also writes the service account id; token
			// enrichment carries it as service_account_id, which services
			// require of platform service callers.
			"service_account_id": "sa-" + seed.ClientID,
		})

		_, _, err := apiClient.OAuth2API.
			CreateOAuth2Client(ctx).
			OAuth2Client(*client).
			Execute()
		if err == nil {
			continue
		}

		if !strings.Contains(err.Error(), "409") {
			return fmt.Errorf("create hydra service client %s: %w", seed.ClientID, err)
		}

		_, _, err = apiClient.OAuth2API.
			SetOAuth2Client(ctx, seed.ClientID).
			OAuth2Client(*client).
			Execute()
		if err != nil {
			return fmt.Errorf("ensure hydra service client %s: %w", seed.ClientID, err)
		}
	}

	return nil
}

func newTestConnectClient[T any](
	ctx context.Context,
	factory commonconnection.ConnectServiceClientFactory[T],
	opts ...common.ClientOption,
) (T, error) {
	var zero T

	httpClient, err := commonconnection.NewHTTPClient(ctx)
	if err != nil {
		return zero, err
	}

	opts = append(opts, common.WithHTTPClient(httpClient))
	return commonconnection.NewConnectClient(ctx, factory, opts...)
}

// setupDeviceClient creates and configures the device client.
func setupDeviceClient(
	ctx context.Context,
	cfg *aconfig.AuthenticationConfig) (devicev1connect.DeviceServiceClient, error) {
	opts, err := common.ClientOptions(ctx, cfg, common.ServiceTarget{
		Endpoint:  cfg.DeviceServiceURI,
		ServiceID: servicecatalog.ServiceDevices,
	})
	if err != nil {
		return nil, err
	}

	return newTestConnectClient(ctx, devicev1connect.NewDeviceServiceClient, opts...)
}

// setupNotificationClient creates and configures the notification client.
func setupNotificationClient(
	ctx context.Context,
	cfg *aconfig.AuthenticationConfig) (notificationv1connect.NotificationServiceClient, error) {
	opts, err := common.ClientOptions(ctx, cfg, common.ServiceTarget{
		Endpoint:  cfg.NotificationServiceURI,
		ServiceID: servicecatalog.ServiceNotification,
	})
	if err != nil {
		return nil, err
	}

	return newTestConnectClient(ctx, notificationv1connect.NewNotificationServiceClient, opts...)
}

// setupPartitionClient creates and configures the partition client.
func setupPartitionClient(
	ctx context.Context,
	cfg *aconfig.AuthenticationConfig) (tenancyv1connect.TenancyServiceClient, error) {
	opts, err := common.ClientOptions(ctx, cfg, common.ServiceTarget{
		Endpoint:  cfg.TenancyServiceURI,
		ServiceID: servicecatalog.ServiceTenancy,
	}, common.WithTraceRequests(), common.WithTraceResponses(), common.WithTraceHeaders())
	if err != nil {
		return nil, err
	}

	return newTestConnectClient(ctx, tenancyv1connect.NewTenancyServiceClient, opts...)
}

func setupAuthContractClient(
	ctx context.Context,
	cfg *aconfig.AuthenticationConfig,
) (tenancyv2connect.AuthContractServiceClient, error) {
	opts, err := common.ClientOptions(ctx, cfg, common.ServiceTarget{
		Endpoint:  cfg.TenancyServiceURI,
		ServiceID: servicecatalog.ServiceTenancy,
	}, common.WithTraceRequests(), common.WithTraceResponses(), common.WithTraceHeaders())
	if err != nil {
		return nil, err
	}

	return newTestConnectClient(ctx, tenancyv2connect.NewAuthContractServiceClient, opts...)
}

// setupProfileClient creates and configures the profile client.
func setupProfileClient(
	ctx context.Context,
	cfg *aconfig.AuthenticationConfig) (profilev1connect.ProfileServiceClient, error) {
	opts, err := common.ClientOptions(ctx, cfg, common.ServiceTarget{
		Endpoint:  cfg.ProfileServiceURI,
		ServiceID: servicecatalog.ServiceProfile,
	})
	if err != nil {
		return nil, err
	}

	return newTestConnectClient(ctx, profilev1connect.NewProfileServiceClient, opts...)
}

func NewPartitionForOAuthClient(ctx context.Context, partitionCli tenancyv1connect.TenancyServiceClient, name, description string, properties data.JSONMap) (*tenancyv1.PartitionObject, error) {

	var propsStruct *structpb.Struct
	if properties != nil {
		propsStruct = properties.ToProtoStruct()
	}

	result, err := partitionCli.CreatePartition(ctx, &tenancyv1.CreatePartitionRequest{
		TenantId:    "c2f4j7au6s7f91uqnojg",
		ParentId:    "c2f4j7au6s7f91uqnokg",
		Name:        name,
		Description: description,
		Properties:  propsStruct,
	})
	if err != nil {
		util.Log(ctx).WithError(err).Error("failed to create partition")
		return nil, err
	}

	return result.GetData(), nil
}
