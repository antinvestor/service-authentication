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

package repository_test

import (
	"testing"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/models"
	"github.com/antinvestor/service-authentication/apps/tenancy/tests"
	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/datastore"
	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/suite"
)

type ClientRepositoryTestSuite struct {
	tests.BaseTestSuite
}

func (s *ClientRepositoryTestSuite) TestGreenfieldSeedUsesOnlyNormalizedAuthContract() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, svc, _ := s.CreateService(t, dep)
		db := svc.DatastoreManager().GetPool(ctx, datastore.DefaultPoolName).DB(ctx, true)

		for table, expected := range map[string]int64{
			"clients":                                   81,   // + service-affiliate (1), + service_overdo, bot_overdo (2), + Daymark app prod/dev (2), + stawi_dev_billing_sandbox (1), + service_payment_paysafe (1), + service_payment_fincra (1), + Tradeflow public client + service-tradeflow SA client (2), + service_notification_ussd, #856 (60) + stawi-imports-web prod/dev + service_commerce + service_procurement + service_notification_whatsapp + service_manufacturing + service_payment_flutterwave + finance + settlement
			"oauth_client_recipients":                   408,  // + service-payment-checkout /settings (1), + service_overdo /notification /trustage, bot_overdo /chat-drone /notification, service-notification /trustage, trustage + chat app prod/dev /overdo (8), + Daymark app prod/dev /daymark (2), + Daymark app prod/dev /profile (2), + chat app prod/dev /chat-drone (2), + service-tenancy /audit (1), + service-commerce /billing (1), + service-geolocation /trustage + trustage /geolocation (2), + stawi_dev_billing_sandbox /billing /checkout (2), + service-ats /billing, service-billing /notification (2), + service_payment_paysafe /payment /settings (2), + trustage /billing (1), + service-billing /trustage, opportunities-matching /billing (2), - payment clients' unused /notification audience (10), + service_payment_fincra /payment /profile /settings (3), + service_ats /matching (1), + operations-formstore /files (1), + opportunities SPA prod/dev /opportunities (2), + commerce /payment, procurement /commerce /trustage, trustage /procurement (4), + trustage /stawi (1), + savings /trustage + trustage /savings (2), + identity /files (1), + operations /funding (1), + limits /trustage + trustage /limits (2), + loans /payment (1), + operations /trustage + trustage /operations (2), + operations /savings (1), + service_notification_ussd /notification /profile /seed + seed /ussd /notification (5), + loans /trustage + trustage /loans (2), + loans /seed (1), + service_imports files/notification, service_commerce (9), service_procurement (4), trustage /commerce (1), service_notification_whatsapp (4), service_manufacturing (2), service_payment_flutterwave (4), service_finance (8), service_settlement (5), trustage stawi (2), chat drone /stawi-settlement (1), chat app prod/dev /stawi-settlement + /stawi-finance (4), settlement /authentication (1), fintech peer audiences for the limits rollout (12), + opportunities-matching /mailbox (1), + service-mailbox /settings (1), + service-tradeflow /ats (1), + trustage /ats (1), + service-tradeflow /identity (1)
			"service_accounts":                          65,   // + service_affiliate (1), + service_overdo, bot_overdo (2), + stawi_dev_billing_sandbox (1), + service_payment_paysafe (1), + service_payment_fincra (1), + service_notification_ussd + service_tradeflow, + service_commerce + service_procurement + service_notification_whatsapp + service_manufacturing + service_payment_flutterwave + service_finance + service_settlement + service_tradeflow
			"service_account_authorization_policies":    65,   // + service_affiliate (1), + service_overdo, bot_overdo (2), + stawi_dev_billing_sandbox (1), + service_payment_paysafe (1), + service_payment_fincra (1), + service_notification_ussd + service_tradeflow
			"service_account_authorization_grants":      279,  // + service_affiliate service_trustage/service_notification/service_ledger/service_payment/service_profile + trustage service_affiliate (6), service_redirect service_trustage (1), + service_tradeflow service_trustage/service_notification/service_profile/service_tenancy (4), + service-payment-checkout service_setting (1), + service_overdo (2), bot_overdo (2), service-notification service_trustage (1), + service-tenancy service_audit (1), + service-ats service_profile partition_only @ root (1), + service-commerce service_billing (1), + service-geolocation service_trustage + trustage service_geolocation (2), + stawi_dev_billing_sandbox service_billing/service_checkout partition_only @ stawi.dev prod (2), + service-ats service_billing partition_only @ Stawi CV partition, prod and dev (2), checkout service_tenancy, service-billing service_notification tree + home-only and service_tenancy (4), + service_payment_paysafe service_payment/service_setting (2), + opportunities-matching service_billing partition_only @ Stawi CV partition, prod and dev (2), + service-billing service_checkout/service_trustage, opportunities-matching service_billing (3), - notification integrations whatsapp/africastalking least privilege (2), - payment accounts least privilege and stripe/flutterwave retired (36), + service_payment_fincra (3), + service_ats Stawi CV Hire: service_tenancy/service_calendar/service_notification @ container descendants + service_notification/service_profile @ Stawi CV partition, prod and dev (10) - its root-tree service_calendar/service_notification grants (2), + service_ats service_notification (1), + formstore service_file (1), + commerce service_payment, procurement service_commerce/service_trustage, trustage service_procurement (4), + trustage service_stawi (1), + savings service_trustage + trustage service_savings (2), + identity service_file (1), + operations service_funding (1), + limits service_trustage + trustage service_limits (2), + loans service_payment (1), + operations service_trustage + trustage service_operations (2), + operations service_savings (1), + service_notification_ussd service_notification/service_profile/service_seed (3) + seed service_notification (1), + loans service_trustage + trustage service_loans (2), + loans service_seed (1), + service_imports files/notification grants, service_commerce (8), service_procurement (2), trustage service_commerce (1), service_notification_whatsapp (4), service_manufacturing (1), service_payment_flutterwave (4), service_finance (7), service_settlement (4), trustage stawi (2), chat drone service_settlement (1), settlement service_authentication (1), finance service_chat (1), settlement service_finance (1), fintech limits rollout (13), + opportunities-matching service_mailbox (1), + service-mailbox service_setting (1) + service_tradeflow service_profile partition_descendants @ Tradeflow container (1), + service_tradeflow service_identity partition_descendants @ Tradeflow container (1)
			"service_account_authorization_permissions": 1835, // + service_tradeflow access_view/access_manage/role_manage/permission_grant (4), + service_affiliate workflow_manage/workflow_view/template_manage/transaction_manage/payment_send/payment_status_view/profile_view + trustage job_run (8), service_redirect workflow_manage/workflow_view (2), + service-payment-dodo payment_status_view (1), + service-payment-checkout payment_refund (1), + service-payment-checkout setting_view (1), + service-authentication contact_reclaim (1), + service-tenancy bot_profile_ensure (1), + service_overdo (5), bot_overdo (6), service-notification service_trustage (2), + service-payment-dodo setting_secret_read (1), + service-tenancy audit_create (1), + fincra/paysafe/whatsapp/africastalking setting_secret_read (4), + service-ats contact_manage/profile_view @ root (2), + service-commerce invoice_view/invoice_manage/payment_record/credit_note_issue, service-billing payment_refund (5), + service-geolocation workflow_manage/workflow_view + trustage scheduler_run (3), + service-billing service_checkout checkout_session_cancel (1), + stawi_dev_billing_sandbox 10 service_billing + 2 service_checkout @ stawi.dev prod (12), + service-payment service_ledger transaction_view/report_view (2), + service-ats invoice_manage/payment_collect and opportunities-matching invoice_manage/invoice_view @ Stawi CV partition, prod and dev (8), checkout contact_manage/partition_view (2), service-billing notification_send/template_manage/partition_view (3), + service_payment_paysafe payment_status_update/payment_status_view/setting_view (3), + opportunities-matching catalog/plan/component/tier_manage @ Stawi CV partition, prod and dev (8) - the same four at the root (4), + service-billing checkout/trustage (4), opportunities-matching service_billing (8), - notification integrations whatsapp/africastalking least privilege (56), - payment accounts least privilege and stripe/flutterwave retired (458), + service_payment_fincra (3), + service_ats Stawi CV Hire grants, prod and dev (24) - its root-tree calendar/notification permissions (8), + service_ats notification_send/template_view (2), + formstore content_upload (1), + commerce payment_send/status_view/search + profile_create, procurement stock_receive/workflow_manage/workflow_view/inventory_manage, trustage goods_receipt_deliver (9), + trustage stawi_job_run (1), + stawi group_obligation_manage (1), + operations payout_outcome_apply x3, savings workflow_manage/view, trustage savings_job_run (6), + identity content_upload/view (2), + operations investor_account_view/manage (2), + limits workflow_manage/view + trustage limits_job_run (3), + loans prompt_initiate (1), + operations workflow_manage/view + trustage operations_job_run (3), + operations savings_account_view, deposit_manage (2), + service_notification_ussd (3) + seed contact_manage, notification_send (2) - seed repayment_manage (1), + loans workflow_manage/workflow_view + trustage loan_job_run (3), + loans seed_loan_paid_off_notify (1), + service_imports content/notification permits, service_commerce (24), service_procurement (9), trustage ledger_post/shops_list (2), service_notification_whatsapp (33), service_manufacturing (39), service_payment_flutterwave (40), service_finance (61), service_settlement (13), trustage (2), chat drone (3), settlement auth_genesis_verify (1), finance service_chat (2), settlement genesis_policy_view (1), loan book finance service_chat (4) + service_settlement (1), chat profile_account_view (1), fintech limits rollout (20), operations loan_view (1), + service_tradeflow workflow_view/workflow_manage/notification_send/template_manage/template_view/profile_view/partition_view/partition_manage (8), + service-ats company-profile profile_create/profile_update and logo content_upload (3), + opportunities-matching service_mailbox connection_manage/consumer_grant_manage/message_view/message_stream_consume/profile_data_manage (5), + service-mailbox service_setting view/manage/secret_manage/secret_read (4), + service_tradeflow service_profile profile_view/profile_create/profile_update/contact_manage @ Tradeflow container descendants (4), + service_tradeflow service_profile profile_create/profile_update/contact_manage @ platform root (3), + service_tradeflow service_identity business_relationship_view/manage @ Tradeflow container descendants (2), + opportunities-matching service_billing invoice_refund @ Stawi CV partitions prod and dev (2)
		} {
			var count int64
			s.Require().NoError(db.Table(table).Count(&count).Error)
			s.Equal(expected, count, table)
		}

		s.False(db.Migrator().HasColumn("clients", "audiences"))
		s.False(db.Migrator().HasColumn("clients", "roles"))
		s.False(db.Migrator().HasColumn("service_accounts", "audiences"))
		s.False(db.Migrator().HasColumn("service_accounts", "client_secret"))

		var invalidRecipients int64
		s.Require().NoError(db.Table("oauth_client_recipients").
			Where("resource_audience NOT LIKE ?", "https://%").
			Count(&invalidRecipients).Error)
		s.Zero(invalidRecipients)

		// The chat app's token must reach both chat services.
		for _, clientID := range []string{"d6qbqdkpf2t52mcunf40", "d6qbqdkpf2t52mcunf4g"} {
			var audiences []string
			s.Require().NoError(db.Table("oauth_client_recipients AS r").
				Joins("JOIN clients AS c ON c.id = r.client_ref").
				Where("c.client_id = ?", clientID).
				Pluck("r.resource_audience", &audiences).Error)
			s.Subset(audiences, []string{
				"https://api.stawi.org/chat-drone",
				"https://api.stawi.org/chat-gateway",
			}, clientID)
		}

		var wildcardPermissions int64
		s.Require().NoError(db.Table("service_account_authorization_permissions").
			Where("permission = ?", "*").
			Count(&wildcardPermissions).Error)
		s.Zero(wildcardPermissions)

		// Every permission namespace a Frame service registers must have exactly
		// one internal service account able to own it (name or client_id).
		for namespace, clientID := range map[string]string{
			"service_chat":       "service-chat-drone",
			"service_finance":    "finance",
			"service_settlement": "settlement",
		} {
			var owners []string
			s.Require().NoError(db.Table("service_accounts").
				Where("name = ? OR replace(client_id, '-', '_') = ?", namespace, namespace).
				Pluck("client_id", &owners).Error)
			s.Equal([]string{clientID}, owners, namespace)
		}
	})
}

func (s *ClientRepositoryTestSuite) TestCreateAndGetByID() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.Server.ClientRepo

		tenant := &models.Tenant{Name: "T"}
		err := deps.TenantRepo.Create(ctx, tenant)
		s.Require().NoError(err)

		partitionID := util.IDString()
		partition := &models.Partition{
			Name: "P",
			BaseModel: data.BaseModel{
				ID: partitionID, TenantID: tenant.ID, PartitionID: partitionID,
			},
		}
		err = deps.PartitionRepo.Create(ctx, partition)
		s.Require().NoError(err)

		clientID := "oauth-" + util.IDString()
		client := &models.Client{
			BaseModel: data.BaseModel{
				TenantID:    tenant.ID,
				PartitionID: partitionID,
			},
			Name:     "Test Client",
			ClientID: clientID,
			Type:     "public",
			Scopes:   "openid offline_access",
		}
		err = repo.Create(ctx, client)
		s.Require().NoError(err)
		s.NotEmpty(client.ID)

		found, err := repo.GetByID(ctx, client.ID)
		s.Require().NoError(err)
		s.Equal("Test Client", found.Name)
		s.Equal(clientID, found.ClientID)
	})
}

func (s *ClientRepositoryTestSuite) TestGetByClientID() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.Server.ClientRepo

		clientID := "unique-" + util.IDString()
		client := &models.Client{
			Name:     "By ClientID",
			ClientID: clientID,
			Type:     "internal",
		}
		err := repo.Create(ctx, client)
		s.Require().NoError(err)

		found, err := repo.GetByClientID(ctx, clientID)
		s.Require().NoError(err)
		s.Equal(client.ID, found.ID)
	})
}

func (s *ClientRepositoryTestSuite) TestGetByClientID_NotFound() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.Server.ClientRepo

		_, err := repo.GetByClientID(ctx, "nonexistent")
		s.Error(err)
	})
}

func (s *ClientRepositoryTestSuite) TestListByPartition() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.Server.ClientRepo

		partitionID := util.IDString()
		for i := range 3 {
			client := &models.Client{
				BaseModel: data.BaseModel{PartitionID: partitionID},
				Name:      "Client",
				ClientID:  util.IDString(),
				Type:      "public",
			}
			err := repo.Create(ctx, client)
			s.Require().NoError(err, "failed creating client %d", i)
		}

		clients, err := repo.ListByPartition(ctx, partitionID)
		s.Require().NoError(err)
		s.GreaterOrEqual(len(clients), 3)
	})
}

func (s *ClientRepositoryTestSuite) TestListByPartition_Empty() {
	s.WithTestDependancies(s.T(), func(t *testing.T, dep *definition.DependencyOption) {
		ctx, _, deps := s.CreateService(t, dep)
		repo := deps.Server.ClientRepo

		clients, err := repo.ListByPartition(ctx, "empty-partition")
		s.Require().NoError(err)
		s.Empty(clients)
	})
}

func TestClientRepository(t *testing.T) {
	suite.Run(t, new(ClientRepositoryTestSuite))
}
