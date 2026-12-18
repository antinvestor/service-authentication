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
	"context"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/jackc/pgx/v5"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/security"
)

const overdoConversationsMigration = "20261219_01_overdo_conversations.sql"

const (
	overdoClient       = "service-overdo"
	overdoBotClient    = "bot-overdo"
	overdoNotification = "service-notification"
	overdoTrustage     = "trustage"
	stawiAppClient     = "d6qbqdkpf2t52mcunf40"
	stawiDevAppClient  = "d6qbqdkpf2t52mcunf4g"

	stawiAppPartition = "9bsv0s0hijjg02qk7l1g"
	stawiAppPath      = "9bsv0s0hijjg02z5lbjg/" + stawiAppPartition
	stawiAppDevPath   = "9bsv0s0hijjg09bzz6dg/9bsv0s0hijjg02qks6i0"

	overdoIDPrefix = "dcinh94pf2tc541s3"
)

// overdoNewAccounts are the service accounts 20261219_01 creates, with every
// audience and grant they may hold.
var overdoNewAccounts = map[string]struct {
	name, profileID string
	audiences       []string
	grants          map[grantKey][]string
}{
	overdoClient: {
		name:      "service_overdo",
		profileID: "dcinh94pf2tc541s3750",
		audiences: []string{"https://api.stawi.org/notification", "https://api.stawi.org/trustage"},
		grants: map[grantKey][]string{
			{"service_notification", models.AuthorizationScopePartitionOnly, stawiAppPartition}: {"notification_send"},
			{"service_notification", models.AuthorizationScopePartitionOnly, ""}:                {"template_manage"},
			{"service_trustage", models.AuthorizationScopePartitionOnly, ""}: {
				"event_ingest", "workflow_manage", "workflow_view",
			},
		},
	},
	overdoBotClient: {
		name:      "bot_overdo",
		profileID: "dcinh94pf2tc541s37c0",
		audiences: []string{"https://api.stawi.org/chat-drone", "https://api.stawi.org/notification"},
		grants: map[grantKey][]string{
			{"service_chat", models.AuthorizationScopePartitionOnly, stawiAppPartition}: {
				"event_send", "room_create", "stawi_card_post", "stawi_room_resolve",
			},
			{"service_notification", models.AuthorizationScopePartitionOnly, stawiAppPartition}: {
				"notification_send", "notification_status_update",
			},
		},
	},
}

// overdoAddedAudiences is the one audience each existing client gains.
var overdoAddedAudiences = map[string]string{
	overdoTrustage:     "https://api.stawi.org/overdo",
	overdoNotification: "https://api.stawi.org/trustage",
	stawiAppClient:     "https://api.stawi.org/overdo",
	stawiDevAppClient:  "https://api.stawi.org/overdo",
}

// overdoCheckedPermissions are all the permissions of the namespaces the
// accounts are checked against; what an account is not granted is refused.
var overdoCheckedPermissions = map[string][]string{
	"service_chat": {
		"event_send", "event_view", "room_create", "room_delete", "room_update", "room_view",
		"stawi_card_post", "stawi_room_resolve", "subscription_manage", "subscription_view",
	},
	"service_notification": peerNamespacePermissions["service_notification"],
	"service_trustage":     peerNamespacePermissions["service_trustage"],
	"service_profile":      peerNamespacePermissions["service_profile"],
	"service_setting":      peerNamespacePermissions["service_setting"],
	"service_tenancy":      tenancyEscalations,
}

// TestOverdoConversationAccounts starts from production before 20261219_01,
// runs it and tenancy's reconciliation, and checks that service_overdo and
// bot_overdo hold exactly the audiences and permissions listed above and are
// refused everything else, with bot_overdo held to the Stawi partition; that
// service_notification may manage and view Trustage workflows at the root
// only; that every other row of the sign-in contract is untouched; and that a
// re-run changes nothing.
func (s *BusinessTestSuite) TestOverdoConversationAccounts() {
	ctx := security.SkipTenancyChecksOnClaims(s.SuiteCtx)
	deps := s.SuiteDeps
	auth := s.SuiteSvc.SecurityManager().GetAuthorizer(ctx)
	other := s.createTestPartition(s.createTestTenant("overdo-other-tenant").GetID())
	other.ParentID = authz.RootPartitionID
	_, err := deps.PartitionRepo.Update(ctx, other, "parent_id")
	s.Require().NoError(err)
	paths := []string{rootPath, stawiAppPath, stawiAppDevPath, other.TenantID + "/" + other.GetID()}

	s.registerPeerNamespaces(ctx)
	s.registerChatNamespace(ctx)
	reconciler := events.NewAuthzServiceAccountSyncEventHandler(
		deps.ServiceAccountRepo, deps.PartitionRepo, deps.AuthorizationPolicyRepo,
		deps.ServiceNamespaceRepo, deps.AuthContractRepo, s.SuiteSvc.EventsManager(), auth,
	)

	// Production before the change.
	s.undoOverdoConversationsMigration(ctx)
	before := s.authContractRows(ctx)
	beforeAudiences := map[string][]string{}
	for clientID := range overdoAddedAudiences {
		beforeAudiences[clientID] = s.clientAudiences(ctx, clientID)
		s.Require().NotEmpty(beforeAudiences[clientID], clientID)
	}
	generation := s.policyGenerations(ctx, []string{overdoNotification})[overdoNotification]

	s.runMigrations(ctx, []string{overdoConversationsMigration})

	s.assertOverdoNewAccounts(ctx)
	for clientID, added := range overdoAddedAudiences {
		want := append(slices.Clone(beforeAudiences[clientID]), added)
		slices.Sort(want)
		s.Equal(want, s.clientAudiences(ctx, clientID), "%s gains one audience and keeps the rest", clientID)
		s.Nil(s.clientSyncedAt(ctx, clientID), "%s is marked for Hydra re-sync", clientID)
	}
	s.assertPendingGeneration(ctx, overdoNotification, generation+1)
	after := s.authContractRows(ctx)
	s.assertOnlyOverdoRowsChanged(before, after)

	// A re-run changes no row at all, not even a timestamp.
	s.runMigrations(ctx, []string{overdoConversationsMigration})
	s.Equal(after, s.authContractRows(ctx), "a re-run changes nothing")

	for clientID := range overdoNewAccounts {
		s.Require().NoError(s.reconcileOverdoAccount(ctx, reconciler, clientID), clientID)
	}
	// service_notification may keep grants pending in namespaces this suite
	// does not register; the Trustage grant is applied either way.
	if reconcileErr := s.reconcileOverdoAccount(ctx, reconciler, overdoNotification); reconcileErr != nil {
		s.Require().ErrorContains(reconcileErr, "invalid authorization policy grant")
	}
	s.assertOverdoAccess(ctx, auth, paths)
	s.assertOverdoBotTuples(ctx)

	// After it is applied, a re-run still changes nothing.
	applied := s.authContractRows(ctx)
	s.runMigrations(ctx, []string{overdoConversationsMigration})
	s.Equal(applied, s.authContractRows(ctx), "a re-run on applied accounts changes nothing")
}

// registerChatNamespace registers service_chat the way chat's setup does.
func (s *BusinessTestSuite) registerChatNamespace(ctx context.Context) {
	now := time.Now().UTC()
	permissions := overdoCheckedPermissions["service_chat"]
	_, err := s.SuiteDeps.ServiceNamespaceRepo.RegisterOwned(ctx, &models.ServiceNamespace{
		Namespace:    "service_chat",
		Permissions:  data.JSONMap{"values": permissions},
		RoleBindings: data.JSONMap{"owner": permissions},
		RegisteredAt: &now,
	}, "test-service-account")
	s.Require().NoError(err)
}

func (s *BusinessTestSuite) assertOverdoNewAccounts(ctx context.Context) {
	for clientID, want := range overdoNewAccounts {
		sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
		s.Require().NoError(err, clientID)
		s.Equal(want.name, sa.Name)
		s.Equal(want.profileID, sa.ProfileID, "%s has a fixed profile id", clientID)
		s.Equal("internal", sa.Type)
		s.Equal(rootPath, sa.TenantID+"/"+sa.PartitionID, "internal accounts live in the root partition")

		cl, err := s.SuiteDeps.ClientRepo.GetByID(ctx, sa.ClientRef)
		s.Require().NoError(err, clientID)
		s.Equal(clientID, cl.ClientID)
		s.Equal(sa.GetID(), cl.ServiceAccountID)
		s.Equal("internal", cl.Type)
		s.Equal("private_key_jwt", cl.TokenEndpointAuthMethod)
		s.Equal("system_int openid", cl.Scopes)
		s.Empty(cl.ClientSecret)
		s.Equal([]any{"client_credentials"}, cl.GrantTypes["types"])
		s.Equal("https://oauth2.stawi.org/.well-known/jwks.json", cl.Properties["jwks_uri"])
		s.Equal(rootPath, cl.TenantID+"/"+cl.PartitionID)
		s.Nil(cl.SyncedAt)

		s.Equal(want.audiences, s.clientAudiences(ctx, clientID), clientID)

		state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
		s.Require().NoError(err, clientID)
		s.Equal(models.AuthorizationPolicyPending, state.Policy.Status)
		got := map[grantKey][]string{}
		for _, grant := range state.Grants {
			permissions := slices.Clone(grant.Permissions)
			slices.Sort(permissions)
			got[grantKey{grant.Namespace, grant.Scope, grant.TargetPartitionID}] = permissions
			if clientID == overdoBotClient {
				s.Equal(models.AuthorizationScopePartitionOnly, grant.Scope)
				s.Equal(stawiAppPartition, grant.TargetPartitionID, "bot_overdo has no grant outside the Stawi partition")
			}
		}
		s.Equal(want.grants, got, clientID)
	}
}

// assertOnlyOverdoRowsChanged compares every row of the sign-in contract: the
// migration adds its own rows, marks the clients that gained an audience
// unsynced and moves service_notification's policy to a new generation.
func (s *BusinessTestSuite) assertOnlyOverdoRowsChanged(before, after map[string]string) {
	changed := map[string]int{}
	for key, row := range before {
		now, ok := after[key]
		s.True(ok, "%s was removed", key)
		if now != row {
			changed[key]++
		}
	}
	s.ElementsMatch([]string{
		"clients/c2f4j7au6s7f91uqnplg",                                // trustage
		"clients/c2f4j7au6s7f91uqnotg",                                // service-notification
		"clients/d6l82t4pf2t82gudn7tg",                                // Stawi app
		"clients/d6l82t4pf2t82gudn7u0",                                // Stawi app, development
		"service_account_authorization_policies/d94lkmcpf2t39vdkor4g", // service_notification
	}, slices.Collect(maps.Keys(changed)), "existing rows changed")

	added := 0
	for key := range after {
		if _, existed := before[key]; existed {
			continue
		}
		added++
		_, id, _ := strings.Cut(key, "/")
		s.True(strings.HasPrefix(id, overdoIDPrefix), "unexpected new row %s", key)
	}
	s.Equal(35, added)
}

func (s *BusinessTestSuite) reconcileOverdoAccount(
	ctx context.Context,
	reconciler *events.AuthzServiceAccountSyncEvent,
	clientID string,
) error {
	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, clientID)
	s.Require().NoError(err, clientID)
	state, err := s.SuiteDeps.AuthorizationPolicyRepo.GetByServiceAccountID(ctx, sa.ID)
	s.Require().NoError(err, clientID)
	payload := map[string]any{
		"id": sa.ID, "generation": float64(state.Policy.Generation), "reason": "startup_reconciliation",
	}
	return reconciler.Execute(ctx, &payload)
}

func (s *BusinessTestSuite) assertOverdoAccess(ctx context.Context, auth security.Authorizer, paths []string) {
	for clientID, account := range overdoNewAccounts {
		granted := map[string]bool{}
		for key, permissions := range account.grants {
			path := rootPath
			if key.target != "" {
				path = stawiAppPath
			}
			for _, permission := range permissions {
				granted[strings.Join([]string{key.namespace, permission, path}, " ")] = true
			}
		}
		for namespace, permissions := range overdoCheckedPermissions {
			for _, permission := range permissions {
				for _, path := range paths {
					check := strings.Join([]string{namespace, permission, path}, " ")
					s.Equal(granted[check], s.allowed(ctx, auth, namespace, path, permission, account.profileID),
						"%s %s", clientID, check)
				}
			}
		}
	}

	sa, err := s.SuiteDeps.ServiceAccountRepo.GetByClientID(ctx, overdoNotification)
	s.Require().NoError(err)
	for _, permission := range overdoCheckedPermissions["service_trustage"] {
		for _, path := range paths {
			want := path == rootPath && (permission == "workflow_manage" || permission == "workflow_view")
			s.Equal(want, s.allowed(ctx, auth, "service_trustage", path, permission, sa.ProfileID),
				"service_notification %s on %s", permission, path)
		}
	}
}

// assertOverdoBotTuples checks what was written to Keto for bot_overdo: every
// permission tuple is on the Stawi partition. tenancy_access#service, which
// every internal account gets and which grants no permission, is left out.
func (s *BusinessTestSuite) assertOverdoBotTuples(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	rows, err := conn.Query(ctx, `SELECT t.namespace || ':' || t.object || '#' || t.relation
		FROM service_account_applied_tuples t
		JOIN service_account_authorization_policies p ON p.id = t.policy_id
		JOIN service_accounts sa ON sa.id = p.service_account_id
		WHERE sa.client_id = $1 AND t.namespace <> 'tenancy_access'`, overdoBotClient)
	s.Require().NoError(err)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	s.Require().NoError(err)
	s.ElementsMatch([]string{
		"service_chat:" + stawiAppPath + "#granted_event_send",
		"service_chat:" + stawiAppPath + "#granted_room_create",
		"service_chat:" + stawiAppPath + "#granted_stawi_card_post",
		"service_chat:" + stawiAppPath + "#granted_stawi_room_resolve",
		"service_notification:" + stawiAppPath + "#granted_notification_send",
		"service_notification:" + stawiAppPath + "#granted_notification_status_update",
	}, got)
}

var authContractTables = []string{
	"clients", "service_accounts", "service_account_profile_bindings", "oauth_client_recipients",
	"service_account_authorization_policies", "service_account_authorization_grants",
	"service_account_authorization_permissions",
}

// authContractRows reads every row of the sign-in contract as JSON, keyed by
// table and id.
func (s *BusinessTestSuite) authContractRows(ctx context.Context) map[string]string {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	out := map[string]string{}
	for _, table := range authContractTables {
		rows, queryErr := conn.Query(ctx, `SELECT t.id, to_jsonb(t)::text FROM `+table+` t`)
		s.Require().NoError(queryErr, table)
		var id, row string
		_, scanErr := pgx.ForEachRow(rows, []any{&id, &row}, func() error {
			out[table+"/"+id] = row
			return nil
		})
		s.Require().NoError(scanErr, table)
	}
	return out
}

// undoOverdoConversationsMigration removes the rows 20261219_01 inserted with
// the suite and marks the accounts it extends synced and applied, as
// production holds them before the migration.
func (s *BusinessTestSuite) undoOverdoConversationsMigration(ctx context.Context) {
	conn, err := pgx.Connect(ctx, s.SuiteDeps.AdminDSN)
	s.Require().NoError(err)
	defer func() { _ = conn.Close(ctx) }()
	for _, table := range authContractTables {
		_, err = conn.Exec(ctx, `DELETE FROM `+table+` WHERE id LIKE $1`, overdoIDPrefix+"%")
		s.Require().NoError(err, table)
	}
	_, err = conn.Exec(ctx, `UPDATE service_account_authorization_policies p
		SET applied_generation = p.generation, status = 'applied',
		    retry_count = 0, last_error_code = '', last_error = '', next_attempt_at = NULL
		FROM service_accounts sa
		WHERE p.service_account_id = sa.id AND sa.client_id = $1`, overdoNotification)
	s.Require().NoError(err)
	s.markClientsSynced(ctx, slices.Collect(maps.Keys(overdoAddedAudiences)))
}
