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

package business

import (
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/currency"
)

// ErrInvalidPartitionProperties is returned when a partition property fails
// validation. Handlers map it to InvalidArgument.
var ErrInvalidPartitionProperties = errors.New("invalid partition properties")

// Branding, locale and currency property keys. The branding rules are the
// ones service-payment's pkg/presentation applies when it renders them.
const (
	PropBrandingName            = "branding_name"
	PropBrandingLogoURL         = "branding_logo_url"
	PropBrandingIconURL         = "branding_icon_url"
	PropBrandingWebsiteURL      = "branding_website_url"
	PropBrandingPrimaryColour   = "branding_primary_colour"
	PropBrandingBackgroundColor = "branding_background_colour"
	PropBrandingAccentColour    = "branding_accent_colour"
	PropSupportEmail            = "support_email"
	PropSupportURL              = "support_url"
	PropPrivacyPolicyURL        = "privacy_policy_url"
	PropTermsOfServiceURL       = "terms_of_service_url"
	PropLocale                  = "locale"
	PropCurrencies              = "currencies"
	PropDefaultCurrency         = "default_currency"

	maxBrandingNameLen = 60
	maxPropertyURLLen  = 500
)

var (
	propertyColourRegexp   = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)      //nolint:gochecknoglobals
	propertyLocaleRegexp   = regexp.MustCompile(`^[a-z]{2}(-[A-Z]{2})?$`) //nolint:gochecknoglobals
	propertyCurrencyRegexp = regexp.MustCompile(`^[A-Z]{3}$`)             //nolint:gochecknoglobals

	propertyURLKeys = []string{ //nolint:gochecknoglobals
		PropBrandingLogoURL, PropBrandingIconURL, PropBrandingWebsiteURL,
		PropSupportURL, PropPrivacyPolicyURL, PropTermsOfServiceURL,
	}
	propertyColourKeys = []string{ //nolint:gochecknoglobals
		PropBrandingPrimaryColour, PropBrandingBackgroundColor, PropBrandingAccentColour,
	}
)

// MergePartitionProperties returns stored with changes applied: a key with a
// nil (JSON null) value is removed, any other key is set, and keys absent
// from changes keep their stored value. stored is not modified.
func MergePartitionProperties(stored, changes map[string]any) map[string]any {
	merged := make(map[string]any, len(stored)+len(changes))
	maps.Copy(merged, stored)
	for key, value := range changes {
		if value == nil {
			delete(merged, key)
			continue
		}
		merged[key] = value
	}
	return merged
}

// ChangedPartitionPropertyKeys lists, sorted, the keys whose value differs
// between before and after (added, removed or changed).
func ChangedPartitionPropertyKeys(before, after map[string]any) []string {
	var changed []string
	for key, value := range after {
		if old, ok := before[key]; !ok || !reflect.DeepEqual(old, value) {
			changed = append(changed, key)
		}
	}
	for key := range before {
		if _, ok := after[key]; !ok {
			changed = append(changed, key)
		}
	}
	slices.Sort(changed)
	return changed
}

// ValidatePartitionProperties checks the branding, locale and currency keys
// set in changes (nil values are deletions and always allowed). merged is the
// full property map after the change; the currency rule (default_currency is
// one of currencies) is checked on it whenever either key changes. Keys not in
// changes are not checked, so a stored value that predates these rules does
// not block unrelated updates.
func ValidatePartitionProperties(changes, merged map[string]any) error {
	for key, value := range changes {
		if value == nil {
			continue
		}
		if err := validatePartitionProperty(key, value); err != nil {
			return fmt.Errorf("%w: %s %w", ErrInvalidPartitionProperties, key, err)
		}
	}

	_, currenciesChanged := changes[PropCurrencies]
	_, defaultChanged := changes[PropDefaultCurrency]
	if !currenciesChanged && !defaultChanged {
		return nil
	}
	defaultCurrency, hasDefault := merged[PropDefaultCurrency].(string)
	if !hasDefault {
		return nil
	}
	listed, _ := stringList(merged[PropCurrencies])
	if !slices.Contains(listed, defaultCurrency) {
		return fmt.Errorf("%w: %s %q is not one of %s", ErrInvalidPartitionProperties,
			PropDefaultCurrency, defaultCurrency, PropCurrencies)
	}
	return nil
}

func validatePartitionProperty(key string, value any) error {
	switch {
	case key == PropBrandingName:
		name, ok := value.(string)
		if !ok {
			return errors.New("must be a string")
		}
		return validateBrandingName(name)
	case slices.Contains(propertyURLKeys, key):
		raw, ok := value.(string)
		if !ok || !isHTTPSURL(raw) {
			return errors.New("must be an https URL")
		}
	case slices.Contains(propertyColourKeys, key):
		raw, ok := value.(string)
		if !ok || !propertyColourRegexp.MatchString(raw) {
			return errors.New("must be a #rrggbb colour")
		}
	case key == PropSupportEmail:
		raw, ok := value.(string)
		if !ok || !isPlainEmail(raw) {
			return errors.New("must be an email address")
		}
	case key == PropLocale:
		raw, ok := value.(string)
		if !ok || !propertyLocaleRegexp.MatchString(raw) {
			return errors.New("must be a language tag such as en or en-KE")
		}
	case key == PropCurrencies:
		list, ok := stringList(value)
		if !ok || len(list) == 0 {
			return errors.New("must be a non-empty list of ISO 4217 codes")
		}
		for i, code := range list {
			if !isISOCurrency(code) {
				return fmt.Errorf("has %q, which is not an ISO 4217 code", code)
			}
			if slices.Contains(list[:i], code) {
				return fmt.Errorf("lists %q twice", code)
			}
		}
	case key == PropDefaultCurrency:
		raw, ok := value.(string)
		if !ok || !isISOCurrency(raw) {
			return errors.New("must be an ISO 4217 code")
		}
	}
	return nil
}

func validateBrandingName(name string) error {
	if strings.TrimSpace(name) == "" {
		return errors.New("must not be empty")
	}
	if utf8.RuneCountInString(name) > maxBrandingNameLen {
		return fmt.Errorf("must be at most %d characters", maxBrandingNameLen)
	}
	if strings.IndexFunc(name, unicode.IsControl) >= 0 {
		return errors.New("must not contain control characters")
	}
	return nil
}

func isHTTPSURL(raw string) bool {
	if raw == "" || len(raw) > maxPropertyURLLen || strings.TrimSpace(raw) != raw {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

func isPlainEmail(raw string) bool {
	if raw == "" || len(raw) > maxPropertyURLLen {
		return false
	}
	addr, err := mail.ParseAddress(raw)
	return err == nil && addr.Name == "" && addr.Address == raw
}

func isISOCurrency(code string) bool {
	if !propertyCurrencyRegexp.MatchString(code) {
		return false
	}
	unit, err := currency.ParseISO(code)
	// ParseISO returns the zero unit for XXX ("no currency").
	return err == nil && unit != (currency.Unit{})
}

func stringList(value any) ([]string, bool) {
	switch typed := value.(type) {
	case []string:
		return typed, true
	case []any:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}
