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

package business_test

import (
	"fmt"
	"net/http"
	"testing"

	aconfig "github.com/antinvestor/service-authentication/apps/tenancy/config"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/pitabwire/frame/v3/client"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/frame/v3/security"
	"github.com/stretchr/testify/suite"
)

// SetupOnlyBootstrapTestSuite builds the service exactly as the setup Job
// does: Init, never Run, so the events queue is never started.
type SetupOnlyBootstrapTestSuite struct {
	tests.BaseTestSuite
}

func TestSetupOnlyBootstrapTestSuite(t *testing.T) {
	s := new(SetupOnlyBootstrapTestSuite)
	s.UnregisteredTenancyNamespace = true
	s.SetupOnly = true
	suite.Run(t, s)
}

// The retire migration leaves the Stripe and Flutterwave accounts pending
// removal. The setup bootstrap must finalise them without the events queue,
// and the Hydra clients must still be removed afterwards by client sync,
// the path the periodic /_internal/sync/clients run drives.
func (s *SetupOnlyBootstrapTestSuite) TestRunSetupBootstrap_RemovesRetiredAccountsWithoutTheEventsQueue() {
	s.WithTestDependancies(s.T(), func(t *testing.T, depOpts *definition.DependencyOption) {
		ctx, svc, deps := s.CreateService(t, depOpts)
		ctx = security.SkipTenancyChecksOnClaims(ctx)
		auth := authz.SerialisedAuthorizer(ctx, svc)

		// As in the setup Job, nothing can be queued.
		s.Require().Error(svc.EventsManager().Emit(ctx, events.EventKeyClientSynchronization, data.JSONMap{"id": "probe"}))

		cfg, ok := svc.Config().(*aconfig.TenancyConfig)
		s.Require().True(ok)
		hydraCli := client.NewManager(t.Context())
		defer hydraCli.Close()
		hydraClientURL := func(clientID string) string {
			return fmt.Sprintf("%s/admin/clients/%s", cfg.GetOauth2ServiceAdminURI(), clientID)
		}
		hydraStatus := func(clientID string) int {
			resp, err := hydraCli.Invoke(ctx, http.MethodGet, hydraClientURL(clientID), nil, nil)
			s.Require().NoError(err)
			_, _ = resp.ToContent(ctx)
			return resp.StatusCode
		}

		clientRefs := map[string]string{}
		for _, clientID := range retiredPaymentClients {
			cl, err := deps.ClientRepo.GetByClientID(ctx, clientID)
			s.Require().NoError(err, clientID)
			clientRefs[clientID] = cl.GetID()
			s.Equal(http.StatusOK, hydraStatus(clientID), "%s is registered in Hydra before removal", clientID)
		}

		bootstrap := business.SetupBootstrapDeps{
			Registry:              tests.SetupRegistryDeps(svc, deps.Server, auth),
			AuthContractRepo:      deps.AuthContractRepo,
			PermissionDescriptors: business.TenancyPermissionDescriptors(),
		}
		s.Require().NoError(business.RunSetupBootstrap(ctx, bootstrap), "setup succeeds without the events queue")
		s.Require().NoError(business.RunSetupBootstrap(ctx, bootstrap), "and again")

		pending, err := deps.ClientRepo.ListPendingHydraRemoval(ctx, 100)
		s.Require().NoError(err)
		pendingIDs := map[string]bool{}
		for _, cl := range pending {
			pendingIDs[cl.GetID()] = true
		}
		for _, clientID := range retiredPaymentClients {
			_, err = deps.ServiceAccountRepo.GetByClientID(ctx, clientID)
			s.Error(err, "%s service account is removed", clientID)
			_, err = deps.ClientRepo.GetByClientID(ctx, clientID)
			s.Error(err, "%s OAuth client is removed", clientID)
			s.True(pendingIDs[clientRefs[clientID]], "%s stays pending Hydra removal", clientID)
		}

		// Client sync, as /_internal/sync/clients re-queues it, deletes the
		// Hydra clients and records it, so they are not re-queued again.
		handler := events.NewClientSynchronizationEventHandler(
			ctx, cfg, hydraCli, deps.ClientRepo, deps.OAuthRecipientRepo, deps.ServiceAccountRepo, deps.Server.AdminManifestRepo,
		)
		for _, cl := range pending {
			payload := map[string]any{"id": cl.GetID()}
			s.Require().NoError(handler.Execute(ctx, &payload), cl.ClientID)
		}
		for _, clientID := range retiredPaymentClients {
			s.Equal(http.StatusNotFound, hydraStatus(clientID), "%s is gone from Hydra", clientID)
		}
		pending, err = deps.ClientRepo.ListPendingHydraRemoval(ctx, 100)
		s.Require().NoError(err)
		s.Empty(pending, "nothing is left pending Hydra removal")
	})
}
