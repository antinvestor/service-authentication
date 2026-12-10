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

package providers

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"time"
)

type AuthProvider interface {
	Name() string

	// Builds the authorization redirect URL
	AuthCodeURL(state, codeChallenge, nonce string) string

	// Completes the login after callback
	CompleteLogin(
		ctx context.Context,
		code string,
		codeVerifier string,
		nonce string,
	) (*AuthenticatedUser, error)
}

// Reauthenticator is implemented by providers that can be asked to make the
// person authenticate again (OIDC max_age, and prompt=login where the
// provider supports it). maxAge is the oldest acceptable authentication.
type Reauthenticator interface {
	ReauthAuthCodeURL(state, codeChallenge, nonce string, maxAge time.Duration) string
}

type AuthenticatedUser struct {
	// AuthTime is the provider's verified id_token auth_time: when the person
	// last authenticated at the provider. Zero when the provider gave none
	// (or is not OIDC), so the login cannot count as fresh.
	AuthTime  time.Time
	Contact   string
	Name      string
	FirstName string
	LastName  string
	// AvatarURL is the external IdP's profile picture URL, when the provider
	// exposes one. Left empty otherwise. Consumers are expected to fetch and
	// copy the bytes into trusted storage rather than persisting the URL.
	AvatarURL string
	Raw       map[string]any
}

type PKCE struct {
	Verifier  string
	Challenge string
}

func NewPKCE() (*PKCE, error) {
	verifierBytes := make([]byte, 32)
	if _, err := rand.Read(verifierBytes); err != nil {
		return nil, err
	}

	verifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
	hash := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(hash[:])

	return &PKCE{
		Verifier:  verifier,
		Challenge: challenge,
	}, nil
}

// IDTokenAuthTime reads auth_time (unix seconds) from verified id_token
// claims; anything missing, malformed or non-positive yields the zero time.
func IDTokenAuthTime(claims map[string]any) time.Time {
	var secs int64
	switch v := claims["auth_time"].(type) {
	case float64:
		secs = int64(v)
	case int64:
		secs = v
	case json.Number:
		n, err := v.Int64()
		if err != nil {
			return time.Time{}
		}
		secs = n
	default:
		return time.Time{}
	}
	if secs <= 0 {
		return time.Time{}
	}
	return time.Unix(secs, 0)
}
