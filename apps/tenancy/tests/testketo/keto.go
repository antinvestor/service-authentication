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

package testketo

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/pitabwire/frame/v3/frametests/definition"
	"github.com/pitabwire/frame/v3/frametests/deps/testoryketo"
)

// ImageName is the Ory Keto image used for test containers.
const ImageName = testoryketo.OryKetoImage

const ketoConfiguration = `
limit:
  max_read_depth: 10

serve:
  read:
    host: 0.0.0.0
    port: 4466
  write:
    host: 0.0.0.0
    port: 4467

log:
  level: debug
  format: text

namespaces:
  location: file:///home/ory/namespaces/tenancy.ts

`

const oplHeader = `import { Namespace, Context } from "@ory/keto-namespace-types"

class profile_user implements Namespace {}

class tenancy_access implements Namespace {
  related: {
    owner: (profile_user | SubjectSet<tenancy_access, "owner">)[]
    admin: (profile_user | SubjectSet<tenancy_access, "admin">)[]
    moderator: (profile_user | SubjectSet<tenancy_access, "moderator">)[]
    member: (profile_user | SubjectSet<tenancy_access, "member">)[]
    service: (profile_user | SubjectSet<tenancy_access, "service">)[]
  }
}

// service_opportunities matches the production class (deployment
// domains/identity/keto/namespaces.ts): crawl_operate is held by the
// partition's owners and admins, not its members.
class service_opportunities implements Namespace {
  related: {
    owner: profile_user[]
    admin: profile_user[]
    operator: profile_user[]
    viewer: profile_user[]
    member: profile_user[]
    service: (profile_user | tenancy_access)[]

    granted_crawl_operate: (profile_user | service_opportunities)[]
  }

  permits = {
    crawl_operate: (ctx: Context): boolean =>
      this.related.admin.includes(ctx.subject) ||
      this.related.owner.includes(ctx.subject) ||
      this.related.granted_crawl_operate.includes(ctx.subject),
  }
}

// service_reviewtest backs the service-declared role tests: reviewer is a
// role only this namespace defines (tenancy_access does not), and
// review_manage is held by owners and reviewers; moderator_view by moderators.
class service_reviewtest implements Namespace {
  related: {
    owner: profile_user[]
    admin: profile_user[]
    moderator: profile_user[]
    reviewer: profile_user[]
    member: profile_user[]
  }

  permits = {
    review_manage: (ctx: Context): boolean =>
      this.related.owner.includes(ctx.subject) ||
      this.related.reviewer.includes(ctx.subject),
    moderator_view: (ctx: Context): boolean =>
      this.related.moderator.includes(ctx.subject),
  }
}

// service_admintest backs the ListAdminManifests tests: settings_view is held
// by every role, settings_manage by owners and admins, moderation_manage by
// owners, admins and moderators.
class service_admintest implements Namespace {
  related: {
    owner: profile_user[]
    admin: profile_user[]
    moderator: profile_user[]
    member: profile_user[]
  }

  permits = {
    settings_view: (ctx: Context): boolean =>
      this.related.owner.includes(ctx.subject) ||
      this.related.admin.includes(ctx.subject) ||
      this.related.moderator.includes(ctx.subject) ||
      this.related.member.includes(ctx.subject),
    settings_manage: (ctx: Context): boolean =>
      this.related.owner.includes(ctx.subject) ||
      this.related.admin.includes(ctx.subject),
    moderation_manage: (ctx: Context): boolean =>
      this.related.owner.includes(ctx.subject) ||
      this.related.admin.includes(ctx.subject) ||
      this.related.moderator.includes(ctx.subject),
  }
}
`

func renderOPLNamespaces() string {
	var builder strings.Builder
	builder.WriteString(oplHeader)

	catalog := testPermissionCatalog()
	namespaces := make([]string, 0, len(catalog))
	for namespace := range catalog {
		namespaces = append(namespaces, namespace)
	}
	sort.Strings(namespaces)
	for _, namespace := range namespaces {
		permissions := catalog[namespace]
		slices.Sort(permissions)

		_, _ = fmt.Fprintf(&builder, "\nclass %s implements Namespace {\n  related: {\n", namespace)
		builder.WriteString("    owner: profile_user[]\n")
		builder.WriteString("    admin: profile_user[]\n")
		builder.WriteString("    operator: profile_user[]\n")
		builder.WriteString("    viewer: profile_user[]\n")
		builder.WriteString("    member: profile_user[]\n")
		for _, permission := range permissions {
			_, _ = fmt.Fprintf(
				&builder,
				"    granted_%s: (profile_user | %s)[]\n",
				permission,
				namespace,
			)
		}
		builder.WriteString("  }\n")

		if len(permissions) > 0 {
			builder.WriteString("\n  permits = {\n")
			for _, permission := range permissions {
				_, _ = fmt.Fprintf(
					&builder,
					"    %s: (ctx: Context): boolean =>\n"+
						"      this.related.owner.includes(ctx.subject) ||\n"+
						"      this.related.granted_%s.includes(ctx.subject),\n",
					permission,
					permission,
				)
			}
			builder.WriteString("  }\n")
		}
		builder.WriteString("}\n")
	}

	return builder.String()
}

func testPermissionCatalog() map[string][]string {
	return map[string][]string{
		"service_billing": {
			"billing_run_manage", "billing_run_view", "catalog_manage", "catalog_view",
			"component_manage", "credit_manage", "credit_note_issue", "credit_view",
			"discount_manage", "discount_view", "invoice_manage", "invoice_refund",
			"invoice_view", "layaway_policy_manage", "payment_collect", "payment_record",
			"plan_manage", "provider_subscription_sync", "subscription_manage",
			"subscription_view", "tier_manage", "usage_ingest", "usage_view",
		},
		"service_calendar": {
			"calendar_availability_manage", "calendar_booking_manage", "calendar_booking_view",
			"calendar_resource_manage", "calendar_resource_view", "calendar_slot_view",
		},
		"service_chat": {
			"event_send", "event_view", "room_create", "room_delete", "room_update", "room_view",
			"stawi_card_post", "stawi_room_resolve", "subscription_manage", "subscription_view",
		},
		"service_notification": {
			"notification_release", "notification_search", "notification_send", "notification_status_update",
			"notification_status_view", "template_manage", "template_view",
		},
		"service_checkout": {"checkout_link_create", "checkout_session_cancel", "checkout_session_create", "checkout_session_view"},
		"service_geolocation": {
			"area_manage", "location_ingest", "scheduler_run", "track_view",
		},
		"service_ledger": {
			"account_manage", "account_view", "book_manage", "book_view", "ledger_manage", "ledger_view",
			"report_view", "transaction_manage", "transaction_view",
		},
		"service_affiliate": {
			"affiliate_enroll", "affiliate_view", "attribution_view", "chain_verify", "code_resolve",
			"commission_view", "conversion_record", "dispute_open", "dispute_resolve", "job_run",
			"link_manage", "payout_method_manage", "payout_view", "profile_attach", "program_manage",
			"review_decide", "tier_manage", "touch_record",
		},
		"service_payment": {"payment_refund", "payment_send", "payment_status_update", "payment_status_view", "prompt_initiate"},
		"service_profile": {
			"contact_manage", "profile_create", "profile_merge", "profile_update", "profile_view",
		},
		"service_setting": {"setting_manage", "setting_secret_manage", "setting_secret_read", "setting_view"},
		"service_tenancy": {
			"access_manage", "access_view", "client_manage", "client_view", "page_manage", "page_view",
			"partition_manage", "partition_view", "permission_grant", "role_manage", "service_account_manage",
			"service_account_view", "tenant_manage", "tenant_view",
		},
		"service_trustage": {
			"event_ingest", "execution_resume", "execution_retry", "execution_view", "instance_retry",
			"instance_view", "signal_send", "workflow_manage", "workflow_view",
		},
	}
}

// NewWithOpts creates a new Keto test resource with OPL namespace support.
func NewWithOpts(
	containerOpts ...definition.ContainerOption,
) definition.TestResource {
	return testoryketo.NewWithNamespaces(
		ketoConfiguration,
		[]testoryketo.NamespaceFile{
			{
				ContainerPath: "/home/ory/namespaces/tenancy.ts",
				Content:       renderOPLNamespaces(),
			},
		},
		containerOpts...,
	)
}
