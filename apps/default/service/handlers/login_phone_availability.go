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
	"context"
	"regexp"
	"strings"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	aconfig "github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/utils"
	"github.com/pitabwire/util"
)

// loginPayloadPhoneLoginComingSoon is the login template flag: true renders an
// email-only form with the "coming soon" notice. Absent means phone sign-in is
// offered, as before the flag existed.
const loginPayloadPhoneLoginComingSoon = "phoneLoginComingSoon"

// phoneLoginAvailable reports whether a sign-in code can reach a phone for
// partitionID. An empty partitionID is a flow with no partition (FedCM cold
// start): the platform switch alone decides.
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

// phoneLoginAvailableForLogin is phoneLoginAvailable for an OAuth login,
// which always belongs to a partition: when the partition is not known and
// some partitions have phone sign-in off, it fails closed.
func phoneLoginAvailableForLogin(cfg *aconfig.AuthenticationConfig, partitionID string) bool {
	if cfg != nil && strings.TrimSpace(partitionID) == "" && hasDisabledPartitions(cfg) {
		return false
	}
	return phoneLoginAvailable(cfg, partitionID)
}

func hasDisabledPartitions(cfg *aconfig.AuthenticationConfig) bool {
	for _, p := range cfg.AuthPhoneLoginDisabledPartitions {
		if strings.TrimSpace(p) != "" {
			return true
		}
	}
	return false
}

// refusesNonEmailContact reports whether contact must be refused for an OAuth
// login of partitionID: while phone sign-in is off only an email is accepted,
// so input the profile service might still read as a phone number
// (extensions, tel: URIs, other digit forms) never gets a code.
func refusesNonEmailContact(cfg *aconfig.AuthenticationConfig, partitionID, contact string) bool {
	if phoneLoginAvailableForLogin(cfg, partitionID) {
		return false
	}
	return !isDeliverableEmail(contact)
}

// emailDomainLabel is one DNS label: letters, digits and inner hyphens.
var emailDomainLabel = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$`)

// isDeliverableEmail is utils.IsEmail with a valid domain (no empty labels,
// no label starting or ending with a hyphen). The profile service rejects
// such domains as email and may read the input as a phone number instead
// ("+254712345678@-.co").
func isDeliverableEmail(contact string) bool {
	contact = strings.TrimSpace(contact)
	if !utils.IsEmail(contact) {
		return false
	}
	domain := contact[strings.LastIndex(contact, "@")+1:]
	for _, label := range strings.Split(domain, ".") {
		if !emailDomainLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// refusesContactWithoutPhoneChannel applies refusesNonEmailContact to a
// login contact submission. When some partitions have phone sign-in off and
// the soft enrichment left the login's partition empty, it resolves the
// partition from the Hydra client first (the result stays on loginEvt).
func (h *AuthServer) refusesContactWithoutPhoneChannel(ctx context.Context, loginEvt *models.LoginEvent, contact string) bool {
	if loginEvt.PartitionID == "" && hasDisabledPartitions(h.config) {
		if tid, pid, err := h.tenancyIDsFromHydraClient(ctx, loginEvt.ClientID); err == nil {
			applyLoginEventTenancy(loginEvt, tid, pid)
		} else {
			util.Log(ctx).WithError(err).Debug("login partition unresolved for phone sign-in check")
		}
	}
	if !refusesNonEmailContact(h.config, loginEvt.PartitionID, contact) {
		return false
	}
	util.Log(ctx).WithField("partition_id", loginEvt.PartitionID).Info("contact refused: phone sign-in is off, email only")
	return true
}

// loginEventPropertyContactType records the contact type a code was sent to,
// so a resend can be refused for a phone once phone sign-in is off.
const loginEventPropertyContactType = "contact_type"

// refusesPhoneResend reports whether a resend for loginEvt would send a code
// to a phone while phone sign-in is off for its flow.
func refusesPhoneResend(cfg *aconfig.AuthenticationConfig, loginEvt *models.LoginEvent) bool {
	if loginEvt == nil || loginEvt.Properties.GetString(loginEventPropertyContactType) != profilev1.ContactType_MSISDN.String() {
		return false
	}
	if loginEvt.ClientID == "" {
		return !phoneLoginAvailable(cfg, "")
	}
	return !phoneLoginAvailableForLogin(cfg, loginEvt.PartitionID)
}
