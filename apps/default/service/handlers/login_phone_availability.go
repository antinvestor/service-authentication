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
	"strings"

	aconfig "github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/antinvestor/service-authentication/apps/default/utils"
)

// loginPayloadPhoneLoginComingSoon is the login template flag: true renders an
// email-only form with the "coming soon" notice. Absent means phone sign-in is
// offered, as before the flag existed.
const loginPayloadPhoneLoginComingSoon = "phoneLoginComingSoon"

// phoneLoginAvailable reports whether a sign-in code can reach a phone for
// partitionID. An empty partitionID (tenancy not resolved yet, FedCM cold
// start) follows the platform switch alone.
func phoneLoginAvailable(cfg *aconfig.AuthenticationConfig, partitionID string) bool {
	if cfg == nil {
		return true
	}
	if !cfg.AuthPhoneLoginEnabled {
		return false
	}
	partitionID = strings.TrimSpace(partitionID)
	if partitionID == "" {
		return true
	}
	for _, disabled := range cfg.AuthPhoneLoginDisabledPartitions {
		if strings.TrimSpace(disabled) == partitionID {
			return false
		}
	}
	return true
}

// refusesPhoneContact reports whether contact is a phone number that cannot
// be used to sign in for partitionID.
func refusesPhoneContact(cfg *aconfig.AuthenticationConfig, partitionID, contact string) bool {
	if phoneLoginAvailable(cfg, partitionID) {
		return false
	}
	return utils.GetContactType(strings.TrimSpace(contact)) == utils.ContactTypePhone
}
