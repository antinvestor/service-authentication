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

package authz

import "slices"

// platformBotProfileIDs lists every BOT profile that service-profile's
// bootstrap migrations create (apps/default/migrations/0001 in
// antinvestor/service-profile: 20260315_system_bot_profile.sql,
// 20260331_bootstrap_profiles.sql, 20260416_stawi_jobs_bot_profiles.sql,
// 20260906_whatsapp_bot_profile.sql).
//
// These bots are platform identities owned by the root tenant. No other
// tenant may bind one to a service account, whether or not tenancy has a
// record of it yet, and the root tenant may reclaim a binding another tenant
// took. The migration 20261129_02_platform_bot_profile_bindings.sql seeds a
// root binding for each id; a test keeps the two in step, and another checks
// this list against service-profile's migrations when
// SERVICE_PROFILE_MIGRATIONS_DIR points at them. When service-profile adds a
// bootstrap bot, add it here and to a new binding migration.
var platformBotProfileIDs = []string{
	"system_bot_profile_01", // system bot
	"d75qclkpf2t1uum8ij40",  // service-authentication
	"d75qclkpf2t1uum8ij4g",  // service-profile
	"d75qclkpf2t1uum8ij50",  // service-tenancy
	"d75qclkpf2t1uum8ij5g",  // service-notification
	"d75qclkpf2t1uum8ij60",  // service-device
	"d75qclkpf2t1uum8ij6g",  // service-settings
	"d75qclkpf2t1uum8ij70",  // service-payment
	"d75qclkpf2t1uum8ij7g",  // service-payment-jenga
	"d75qclkpf2t1uum8ij80",  // service-ledger
	"d75qclkpf2t1uum8ij8g",  // service-billing
	"d75qclkpf2t1uum8ij90",  // service-files
	"d75qclkpf2t1uum8ij9g",  // service-chat-drone
	"d75qclkpf2t1uum8ija0",  // service-chat-gateway
	"d75qclkpf2t1uum8ijag",  // foundry
	"d75qclkpf2t1uum8ijb0",  // gitvault
	"d75qclkpf2t1uum8ijbg",  // trustage
	"d75qclkpf2t1uum8ijc0",  // service-notification-africastalking
	"d75qclkpf2t1uum8ijcg",  // service-notification-emailsmtp
	"d75qclkpf2t1uum8ijd0",  // service-lender
	"d75qclkpf2t1uum8ijdg",  // service-identity
	"d75qclkpf2t1uum8ije0",  // service-loans
	"d75qclkpf2t1uum8ijeg",  // service-origination
	"d75qclkpf2t1uum8ijf0",  // service-funding
	"d75qclkpf2t1uum8ijfg",  // service-savings
	"d75qclkpf2t1uum8ijg0",  // service-operations
	"d75qclkpf2t1uum8ijgg",  // service-seed
	"d75qclkpf2t1uum8ijh0",  // service-stawi
	"d75qclkpf2t1uum8ijhg",  // stawi-jobs-candidates
	"d75qclkpf2t1uum8iji0",  // stawi-jobs-crawler
	"d75qclkpf2t1uum8ijig",  // stawi-jobs-api
	"d75qclkpf2t1uum8ijj0",  // stawi-jobs-scheduler
	"daenc7kpf2t8pa1q04hg",  // service-notification-whatsapp
}

// PlatformBotProfileIDs returns a copy of the platform bootstrap bot ids.
func PlatformBotProfileIDs() []string {
	return slices.Clone(platformBotProfileIDs)
}

// IsPlatformBotProfile reports whether profileID is a platform bootstrap bot.
func IsPlatformBotProfile(profileID string) bool {
	return slices.Contains(platformBotProfileIDs, profileID)
}
