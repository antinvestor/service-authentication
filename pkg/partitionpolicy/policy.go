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

package partitionpolicy

import "strings"

const (
	PropertyAllowAutoAccess       = "allow_auto_access"
	PropertyAllowAutoAccessSetup  = "allow_auto_access_setup"
	PropertyAccessRequestURI      = "access_request_uri"
	PropertyAccessInstructionsURI = "access_instructions_uri"
	PropertySupportContacts       = "support_contacts"

	// PropertyAuthorityBoundary marks a partition that authority held above it
	// does not reach: neither a role on an ancestor nor on the tenant root
	// grants anything on it or its descendants (platform authority still
	// does). The Stawi CV Hire containers carry it, so Stawi CV tenant admins
	// cannot manage the containers or the employer workspaces below them.
	PropertyAuthorityBoundary = "authority_boundary"
)

// InvitationOnly reports whether the properties describe a Tradeflow business
// or branch workspace. Those partitions are invitation-only: membership comes
// from an access an owner or admin created, never from signing in or a party
// association, so allow_auto_access is forced off.
func InvitationOnly(properties map[string]any) bool {
	if len(properties) == 0 {
		return false
	}
	if product, ok := stringProperty(properties, "product"); ok && strings.EqualFold(strings.TrimSpace(product), "tradeflow") {
		return true
	}
	kind, _ := properties["kind"].(string)
	switch strings.TrimSpace(kind) {
	case "tradeflow_business", "tradeflow_branch":
		return true
	}
	return false
}

// AuthorityBoundary reports whether the partition properties mark an
// authority boundary.
func AuthorityBoundary(properties map[string]any) bool {
	boundary, ok := boolProperty(properties, PropertyAuthorityBoundary)
	return ok && boundary
}

func AllowAutoAccess(properties map[string]any, defaultValue bool) bool {
	if len(properties) == 0 {
		return defaultValue
	}

	if allow, ok := boolProperty(properties, PropertyAllowAutoAccess); ok {
		return allow
	}
	if allow, ok := boolProperty(properties, PropertyAllowAutoAccessSetup); ok {
		return allow
	}

	return defaultValue
}

func AccessRequestURI(properties map[string]any) string {
	if len(properties) == 0 {
		return ""
	}

	if uri, ok := stringProperty(properties, PropertyAccessRequestURI); ok {
		return uri
	}
	if uri, ok := stringProperty(properties, PropertyAccessInstructionsURI); ok {
		return uri
	}

	return ""
}

func SupportContacts(properties map[string]any) map[string]string {
	contacts := make(map[string]string)
	if len(properties) == 0 {
		return contacts
	}

	nested, ok := properties[PropertySupportContacts].(map[string]any)
	if ok {
		for key, value := range nested {
			stringValue, stringOK := value.(string)
			if !stringOK {
				continue
			}

			stringValue = strings.TrimSpace(stringValue)
			if stringValue == "" {
				continue
			}

			contacts[key] = stringValue
		}
	}

	for _, fallback := range []struct {
		source string
		target string
	}{
		{source: "email", target: "email"},
		{source: "support_email", target: "email"},
		{source: "msisdn", target: "msisdn"},
		{source: "phone", target: "msisdn"},
		{source: "support_phone", target: "msisdn"},
	} {
		if _, exists := contacts[fallback.target]; exists {
			continue
		}

		value, ok := stringProperty(properties, fallback.source)
		if ok {
			contacts[fallback.target] = strings.TrimSpace(value)
		}
	}

	return contacts
}

func boolProperty(properties map[string]any, key string) (bool, bool) {
	value, ok := properties[key]
	if !ok {
		return false, false
	}

	allow, ok := value.(bool)
	return allow, ok
}

func stringProperty(properties map[string]any, key string) (string, bool) {
	value, ok := properties[key]
	if !ok {
		return "", false
	}

	uri, ok := value.(string)
	return uri, ok && uri != ""
}
