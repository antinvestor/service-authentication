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
	"testing"

	client "github.com/ory/hydra-client-go/v25"
	"github.com/stretchr/testify/require"
)

func TestLoginRequestWantsReauthentication(t *testing.T) {
	const base = "https://auth.example/oauth2/auth?client_id=c&response_type=code&scope=openid"
	tests := []struct {
		name       string
		requestURL string
		want       bool
	}{
		{"plain request", base, false},
		{"prompt=login", base + "&prompt=login", true},
		{"prompt with several values", base + "&prompt=consent+login", true},
		{"prompt=consent only", base + "&prompt=consent", false},
		{"prompt=none", base + "&prompt=none", false},
		{"max_age=0", base + "&max_age=0", true},
		{"max_age=300", base + "&max_age=300", true},
		{"unparsable url", "://bad\x7f", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := &client.OAuth2LoginRequest{RequestUrl: tc.requestURL}
			require.Equal(t, tc.want, loginRequestWantsReauthentication(req))
		})
	}
	require.False(t, loginRequestWantsReauthentication(nil))
}
