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
	"encoding/json"
	"os"

	"github.com/pitabwire/util"
)

// servicePaymentPermissions is what service-payment v0.18.4 and v0.18.5 both
// declare; only the member binding differs between them.
var servicePaymentPermissions = []string{
	"payment_link_create", "payment_receive", "payment_refund", "payment_release",
	"payment_search", "payment_send", "payment_status_update", "payment_status_view",
	"prompt_initiate", "reconcile", "route_manage", "route_view",
}

// servicePaymentBindings returns the role bindings a release registers,
// sorted the way registration stores them.
func servicePaymentBindings(memberRouteView bool) map[string][]string {
	staff := []string{
		"payment_link_create", "payment_receive", "payment_refund", "payment_release",
		"payment_search", "payment_send", "payment_status_update", "payment_status_view",
		"prompt_initiate", "reconcile", "route_manage", "route_view",
	}
	member := []string{"payment_search", "payment_status_view"}
	if memberRouteView {
		member = append(member, "route_view")
	}
	return map[string][]string{
		"owner":    staff,
		"admin":    staff,
		"service":  staff,
		"operator": {"payment_link_create", "payment_receive", "payment_release", "payment_search", "payment_send", "payment_status_view", "prompt_initiate", "route_view"},
		"viewer":   {"payment_search", "payment_status_view", "route_view"},
		"member":   member,
	}
}

// 20261219_02 narrows the v0.18.4 service_payment registration to the
// v0.18.5 manifest, which no longer binds route_view to member, so the
// additive-only registration accepts v0.18.5. A re-run changes nothing.
func (s *BusinessTestSuite) TestServicePaymentMemberRouteViewMigration() {
	ctx := s.SuiteCtx
	sqlFile, err := os.ReadFile("../../migrations/0001/20261219_02_service_payment_member_route_view.sql")
	s.Require().NoError(err)

	permissions, err := json.Marshal(map[string][]string{"values": servicePaymentPermissions})
	s.Require().NoError(err)
	v0184Bindings, err := json.Marshal(servicePaymentBindings(true))
	s.Require().NoError(err)

	conn := s.adminConn()
	tx, err := conn.Begin(ctx)
	s.Require().NoError(err)
	defer func() { _ = tx.Rollback(context.Background()) }()

	_, err = tx.Exec(ctx, `DELETE FROM service_namespaces WHERE namespace = 'service_payment'`)
	s.Require().NoError(err)
	_, err = tx.Exec(ctx, `INSERT INTO service_namespaces
		(id, created_at, modified_at, version, tenant_id, partition_id, namespace,
		 owner_service_account_id, domain, permissions, role_bindings, registered_at,
		 generation, reconciled_generation)
		VALUES ($1, NOW(), NOW(), 1, '', '', 'service_payment', 'service-payment-sa', 'platform',
		        $2, $3, NOW(), 4, 4)`,
		util.IDString(), permissions, v0184Bindings)
	s.Require().NoError(err)

	readBindings := func() (map[string][]string, int64) {
		var raw []byte
		var generation int64
		s.Require().NoError(tx.QueryRow(ctx, `SELECT role_bindings, generation FROM service_namespaces
			WHERE namespace = 'service_payment'`).Scan(&raw, &generation))
		bindings := map[string][]string{}
		s.Require().NoError(json.Unmarshal(raw, &bindings))
		return bindings, generation
	}

	_, err = tx.Exec(ctx, string(sqlFile))
	s.Require().NoError(err)
	bindings, generation := readBindings()
	s.Equal(servicePaymentBindings(false), bindings,
		"the stored bindings must equal the v0.18.5 manifest so registration finds no removal")
	s.Equal(int64(5), generation, "the narrowing bumps the generation so the next registration reconciles")

	_, err = tx.Exec(ctx, string(sqlFile))
	s.Require().NoError(err)
	bindings, generation = readBindings()
	s.Equal(servicePaymentBindings(false), bindings)
	s.Equal(int64(5), generation, "a re-run is a no-op")
}
