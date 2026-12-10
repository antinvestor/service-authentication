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
	"bytes"
	"testing"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/pitabwire/frame/v3/data"
	"github.com/stretchr/testify/require"
)

func TestPhoneLoginAvailable(t *testing.T) {
	tests := []struct {
		name      string
		cfg       *config.AuthenticationConfig
		partition string
		want      bool
	}{
		{name: "no config keeps phone sign-in", cfg: nil, partition: "p1", want: true},
		{name: "platform on, no partition", cfg: &config.AuthenticationConfig{AuthPhoneLoginEnabled: true}, want: true},
		{name: "platform on, partition not listed", cfg: &config.AuthenticationConfig{AuthPhoneLoginEnabled: true, AuthPhoneLoginDisabledPartitions: []string{"p2"}}, partition: "p1", want: true},
		{name: "platform on, partition listed", cfg: &config.AuthenticationConfig{AuthPhoneLoginEnabled: true, AuthPhoneLoginDisabledPartitions: []string{"p2", " p1 "}}, partition: "p1", want: false},
		{name: "platform on, unknown partition ignores the list", cfg: &config.AuthenticationConfig{AuthPhoneLoginEnabled: true, AuthPhoneLoginDisabledPartitions: []string{"p1"}}, partition: "", want: true},
		{name: "platform off", cfg: &config.AuthenticationConfig{AuthPhoneLoginEnabled: false}, partition: "p1", want: false},
		{name: "platform off, no partition", cfg: &config.AuthenticationConfig{AuthPhoneLoginEnabled: false}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, phoneLoginAvailable(tt.cfg, tt.partition))
		})
	}
}

func TestRefusesNonEmailContact(t *testing.T) {
	off := &config.AuthenticationConfig{AuthPhoneLoginEnabled: false}
	on := &config.AuthenticationConfig{AuthPhoneLoginEnabled: true, AuthPhoneLoginDisabledPartitions: []string{"p-off"}}
	tests := []struct {
		name      string
		cfg       *config.AuthenticationConfig
		partition string
		contact   string
		want      bool
	}{
		{name: "platform off refuses phone", cfg: off, contact: "+254712345678", want: true},
		{name: "platform off refuses phone with spaces", cfg: off, contact: "  +254712345678 ", want: true},
		{name: "platform off accepts email", cfg: off, contact: "jane@example.com", want: false},
		{name: "platform off refuses non-email input", cfg: off, contact: "not-a-contact", want: true},
		{name: "platform off refuses phone with extension", cfg: off, contact: "+254712345678 x1", want: true},
		{name: "platform off refuses tel URI", cfg: off, contact: "tel:+254712345678", want: true},
		{name: "platform off refuses full-width digits", cfg: off, contact: "+２５４７１２３４５６７８", want: true},
		{name: "platform off refuses a phone dressed as an email", cfg: off, contact: "+254712345678@-.co", want: true},
		{name: "platform on leaves junk to later validation", cfg: on, partition: "p-on", contact: "not-a-contact", want: false},
		{name: "platform on accepts phone", cfg: on, partition: "p-on", contact: "+254712345678", want: false},
		{name: "disabled partition refuses phone", cfg: on, partition: "p-off", contact: "+254712345678", want: true},
		{name: "disabled partition accepts email", cfg: on, partition: "p-off", contact: "jane@example.com", want: false},
		{name: "partition unknown while some are off fails closed", cfg: on, partition: "", contact: "+254712345678", want: true},
		{name: "partition unknown, no partition list: platform decides", cfg: &config.AuthenticationConfig{AuthPhoneLoginEnabled: true}, partition: "", contact: "+254712345678", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, refusesNonEmailContact(tt.cfg, tt.partition, tt.contact))
		})
	}
}

func TestLoginErrorMessagePhoneUnavailable(t *testing.T) {
	h := &AuthServer{}
	require.Equal(t, phoneLoginComingSoonMessage, h.loginErrorMessage(t.Context(), nil, loginErrorPhoneUnavailable))
}

func TestLoginPagePhoneSignInStates(t *testing.T) {
	const notice = "Phone sign-in is coming soon — please use your email for now."

	t.Run("phone available offers email or phone", func(t *testing.T) {
		payload := baseLoginPayload()
		payload[loginPayloadPhoneLoginComingSoon] = false
		html := renderLoginPage(t, payload)

		require.Contains(t, html, "Email or Phone")
		require.Contains(t, html, `name="contactDetail"`)
		require.NotContains(t, html, notice)
		require.NotContains(t, html, `data-phone-login="coming-soon"`)
	})

	t.Run("flag absent keeps phone sign-in", func(t *testing.T) {
		html := renderLoginPage(t, baseLoginPayload())
		require.Contains(t, html, "Email or Phone")
		require.NotContains(t, html, notice)
	})

	t.Run("no phone channel asks for email only", func(t *testing.T) {
		payload := baseLoginPayload()
		payload[loginPayloadPhoneLoginComingSoon] = true
		html := renderLoginPage(t, payload)

		require.Contains(t, html, notice)
		require.Contains(t, html, `data-phone-login="coming-soon"`)
		require.Contains(t, html, `type="email"`)
		require.Contains(t, html, `name="contactDetail"`)
		require.NotContains(t, html, "Email or Phone")
		require.NotContains(t, html, "+1234567890")
	})
}

func TestFedCMLoginPagePhoneSignInStates(t *testing.T) {
	render := func(t *testing.T, comingSoon bool) string {
		t.Helper()
		var buf bytes.Buffer
		require.NoError(t, fedcmLoginTmpl.Execute(&buf, map[string]any{
			"t":                              map[string]string{},
			"error":                          "",
			loginPayloadPhoneLoginComingSoon: comingSoon,
		}))
		return buf.String()
	}

	on := render(t, false)
	require.Contains(t, on, "Email or Phone")
	require.NotContains(t, on, "coming soon")

	off := render(t, true)
	require.Contains(t, off, "Phone sign-in is coming soon")
	require.Contains(t, off, `type="email"`)
	require.Contains(t, off, `name="contact"`)
	require.NotContains(t, off, "Email or Phone")
}

func TestRefusesPhoneResend(t *testing.T) {
	off := &config.AuthenticationConfig{AuthPhoneLoginEnabled: false}
	on := &config.AuthenticationConfig{AuthPhoneLoginEnabled: true, AuthPhoneLoginDisabledPartitions: []string{"p-off"}}
	event := func(clientID, partition, contactType string) *models.LoginEvent {
		e := &models.LoginEvent{ClientID: clientID, Properties: data.JSONMap{}}
		e.PartitionID = partition
		if contactType != "" {
			e.Properties[loginEventPropertyContactType] = contactType
		}
		return e
	}
	phone := profilev1.ContactType_MSISDN.String()
	email := profilev1.ContactType_EMAIL.String()
	tests := []struct {
		name string
		cfg  *config.AuthenticationConfig
		evt  *models.LoginEvent
		want bool
	}{
		{name: "nil event", cfg: off, evt: nil, want: false},
		{name: "platform off, phone", cfg: off, evt: event("c1", "p1", phone), want: true},
		{name: "platform off, email", cfg: off, evt: event("c1", "p1", email), want: false},
		{name: "platform off, contact type not recorded", cfg: off, evt: event("c1", "p1", ""), want: false},
		{name: "platform on, phone", cfg: on, evt: event("c1", "p1", phone), want: false},
		{name: "partition off, phone", cfg: on, evt: event("c1", "p-off", phone), want: true},
		{name: "fedcm cold start follows the platform switch", cfg: on, evt: event("", "", phone), want: false},
		{name: "fedcm cold start, platform off", cfg: off, evt: event("", "", phone), want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, refusesPhoneResend(tt.cfg, tt.evt))
		})
	}
}

func TestIsDeliverableEmail(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"jane@example.com", true},
		{" jane.doe+jobs@mail.example.co.ke ", true},
		{"jane@ex-ample.com", true},
		{"+254712345678@-.co", false},
		{"jane@-example.com", false},
		{"jane@example-.com", false},
		{"jane@example..com", false},
		{"+254712345678", false},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			require.Equal(t, tt.want, isDeliverableEmail(tt.in))
		})
	}
}
