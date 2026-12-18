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

package config

import "github.com/pitabwire/frame/v3/config"

type TenancyConfig struct {
	config.ConfigurationDefault

	NotificationServiceURI                   string `envDefault:"127.0.0.1:7020" env:"NOTIFICATION_SERVICE_URI"`
	NotificationServiceWorkloadAPITargetPath string `envDefault:"/ns/notifications/sa/service-notification" env:"NOTIFICATION_SERVICE_WORKLOAD_API_TARGET_PATH"`

	ProfileServiceURI                   string `envDefault:"127.0.0.1:7010" env:"PROFILE_SERVICE_URI"`
	ProfileServiceWorkloadAPITargetPath string `envDefault:"/ns/profile/sa/service-profile" env:"PROFILE_SERVICE_WORKLOAD_API_TARGET_PATH"`

	// AuditServiceURI is the audit service endpoint. Empty: write RPCs are
	// audited to the structured log only.
	AuditServiceURI string `envDefault:"" env:"AUDIT_SERVICE_URI"`

	// AccessBootstrapGrants is a JSON array of declarative access grants the
	// setup Job applies through the normal access flow, e.g.
	// [{"partition_id":"…","contact":"someone@example.com","role":"owner"}]
	// (contact or profile_id). Read by the setup Job only, and re-applied by
	// every setup run: an access or role removed through the access screens
	// returns at the next release unless its grant is removed here too.
	AccessBootstrapGrants string `env:"ACCESS_BOOTSTRAP_GRANTS"`
	// AccessBootstrapAllowRoot must be true for a grant on the root partition
	// (a platform super-user) to be honoured; otherwise it is refused.
	AccessBootstrapAllowRoot bool `env:"ACCESS_BOOTSTRAP_ALLOW_ROOT" envDefault:"false"`
	// ReservedRolesCleanup is the setup Job's handling of partition roles
	// named after a platform role (internal, service, system_*, …): "report"
	// (default) logs the evidence and changes nothing; "enforce" retires the
	// roles, deletes their Keto tuples and revokes their holders' Hydra
	// sessions.
	ReservedRolesCleanup string `env:"RESERVED_ROLES_CLEANUP" envDefault:"report"`
	// RemovedAccessSweep is the setup Job's handling of Keto tuples left for
	// people whose access to a partition was removed: "report" counts them
	// and changes nothing, "apply" deletes them. Any other value, including
	// unset, skips the sweep.
	RemovedAccessSweep string `env:"REMOVED_ACCESS_SWEEP" envDefault:"off"`
}
