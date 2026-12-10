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
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestValidatePartitionProperties_AcceptsValidBranding(t *testing.T) {
	t.Parallel()

	changes := map[string]any{
		"branding_name":              "Stawi Jobs",
		"branding_logo_url":          "https://cdn.stawi.org/logo.png",
		"branding_icon_url":          "https://cdn.stawi.org/icon.png",
		"branding_website_url":       "https://stawi.org/",
		"branding_primary_colour":    "#1A2b3C",
		"branding_background_colour": "#ffffff",
		"branding_accent_colour":     "#000000",
		"support_email":              "help@stawi.org",
		"support_url":                "https://stawi.org/help",
		"privacy_policy_url":         "https://stawi.org/privacy",
		"terms_of_service_url":       "https://stawi.org/terms",
		"locale":                     "en-KE",
		"currencies":                 []any{"KES", "USD"},
		"default_currency":           "USD",
		"unrelated_key":              map[string]any{"anything": 1.0},
	}
	require.NoError(t, ValidatePartitionProperties(changes, changes))
}

func TestValidatePartitionProperties_RejectsInvalidBranding(t *testing.T) {
	t.Parallel()

	cases := []struct {
		key   string
		value any
	}{
		{"branding_name", ""},
		{"branding_name", "   "},
		{"branding_name", strings.Repeat("n", 61)},
		{"branding_name", "bad\x07name"},
		{"branding_name", 12.0},
		{"branding_logo_url", "http://cdn.stawi.org/logo.png"},
		{"branding_logo_url", "https://user:pw@cdn.stawi.org/logo.png"},
		{"branding_logo_url", "https://" + strings.Repeat("a", 500) + ".org"},
		{"branding_icon_url", "javascript:alert(1)"},
		{"branding_website_url", "stawi.org"},
		{"support_url", "ftp://stawi.org"},
		{"privacy_policy_url", "https://"},
		{"terms_of_service_url", true},
		{"branding_primary_colour", "#fff"},
		{"branding_background_colour", "red"},
		{"branding_accent_colour", "#12345g"},
		{"support_email", "not-an-email"},
		{"support_email", "Help <help@stawi.org>"},
		{"support_email", " help@stawi.org"},
		{"locale", "english"},
		{"locale", "en_KE"},
		{"locale", "EN"},
		{"currencies", []any{}},
		{"currencies", []any{"KES", "KES"}},
		{"currencies", []any{"kes"}},
		{"currencies", []any{"ABC"}},
		{"currencies", []any{"XXX"}},
		{"currencies", "KES"},
		{"currencies", []any{1.0}},
		{"default_currency", "ABC"},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			t.Parallel()
			changes := map[string]any{tc.key: tc.value}
			err := ValidatePartitionProperties(changes, changes)
			require.ErrorIs(t, err, ErrInvalidPartitionProperties, "%s=%v", tc.key, tc.value)
			require.ErrorContains(t, err, tc.key)
		})
	}
}

func TestValidatePartitionProperties_DefaultCurrencyMustBeListed(t *testing.T) {
	t.Parallel()

	stored := map[string]any{"currencies": []any{"KES", "UGX"}, "default_currency": "KES"}
	cases := []struct {
		name    string
		changes map[string]any
		wantErr bool
	}{
		{name: "default in stored list", changes: map[string]any{"default_currency": "UGX"}},
		{name: "default not in stored list", changes: map[string]any{"default_currency": "USD"}, wantErr: true},
		{name: "list drops stored default", changes: map[string]any{"currencies": []any{"UGX"}}, wantErr: true},
		{name: "list and default together", changes: map[string]any{"currencies": []any{"USD"}, "default_currency": "USD"}},
		{name: "default without any list", changes: map[string]any{"currencies": nil, "default_currency": "KES"}, wantErr: true},
		{name: "deleting both", changes: map[string]any{"currencies": nil, "default_currency": nil}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			merged := MergePartitionProperties(stored, tc.changes)
			err := ValidatePartitionProperties(tc.changes, merged)
			if tc.wantErr {
				require.ErrorIs(t, err, ErrInvalidPartitionProperties)
				return
			}
			require.NoError(t, err)
		})
	}
}

func TestValidatePartitionProperties_IgnoresUntouchedAndDeletedKeys(t *testing.T) {
	t.Parallel()

	// A stored value that predates validation does not block other updates,
	// and deleting an invalid value is allowed.
	stored := map[string]any{"branding_primary_colour": "blue", "support_email": "bad"}
	changes := map[string]any{"branding_name": "Stawi", "support_email": nil}
	require.NoError(t, ValidatePartitionProperties(changes, MergePartitionProperties(stored, changes)))
}

func TestMergePartitionProperties_SetsDeletesAndKeeps(t *testing.T) {
	t.Parallel()

	stored := map[string]any{"keep": "k", "replace": "old", "remove": "gone"}
	merged := MergePartitionProperties(stored, map[string]any{"replace": "new", "remove": nil, "add": 1.0})

	require.Equal(t, map[string]any{"keep": "k", "replace": "new", "add": 1.0}, merged)
	require.Equal(t, "old", stored["replace"], "the stored map is not modified")
}

func TestChangedPartitionPropertyKeys_ListsOnlyRealChanges(t *testing.T) {
	t.Parallel()

	before := map[string]any{"same": "v", "nested": map[string]any{"a": 1.0}, "removed": "x", "changed": "a"}
	after := map[string]any{"same": "v", "nested": map[string]any{"a": 1.0}, "changed": "b", "added": true}

	require.Equal(t, []string{"added", "changed", "removed"}, ChangedPartitionPropertyKeys(before, after))
}
