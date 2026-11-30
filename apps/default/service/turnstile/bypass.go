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

package turnstile

// In-cluster bypass for the platform's automated sign-in (the deploy repo's
// tests/e2e/login-email-otp.sh, which drives a headless browser that cannot
// solve a managed challenge).
//
// The bypass is honoured only when ALL of these hold:
//
//  1. TURNSTILE_BYPASS_KEY is configured (>= 32 bytes; absent everywhere but
//     the environments that run the automated sign-in).
//  2. The request did not traverse Cloudflare: neither CF-Connecting-IP nor
//     CF-Ray is present. Cloudflare sets both on every proxied request and
//     overwrites client-supplied values, and the edge Envoy is a ClusterIP
//     Service whose only public ingress is the Cloudflare tunnel, so a public
//     client cannot produce a request without them.
//  3. The X-Stawi-Turnstile-Bypass header carries
//     "v1.<exp unix seconds>.<base64url HMAC-SHA256>" where the MAC covers
//     the login event id of the form being submitted and the expiry, the
//     expiry is in the future and at most MaxBypassLifetime away.
//
// The key never leaves the cluster Secret and the operator host that runs
// the sign-in; the browser only ever sees a token bound to one login event
// that expires within minutes.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"time"
)

const (
	// BypassHeader carries the signed bypass token.
	BypassHeader = "X-Stawi-Turnstile-Bypass"
	// MaxBypassLifetime bounds how far in the future a token may expire.
	MaxBypassLifetime = 10 * time.Minute

	bypassVersion      = "v1"
	bypassDomain       = "stawi-turnstile-bypass/v1"
	minBypassKeyLength = 32
)

// SignBypass mints a bypass token for subject (a login event id) expiring at
// exp. Exposed for tests and tooling; production signing happens in the
// deploy repo's e2e wrapper with the same construction.
func SignBypass(key []byte, subject string, exp time.Time) string {
	expStr := strconv.FormatInt(exp.Unix(), 10)
	return bypassVersion + "." + expStr + "." + bypassMAC(key, subject, expStr)
}

func bypassMAC(key []byte, subject, expStr string) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(bypassDomain + "\n" + subject + "\n" + expStr))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (v *Verifier) validBypass(token, subject string) bool {
	if subject == "" || len(v.bypassKey) == 0 {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != bypassVersion {
		return false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || parts[1] != strconv.FormatInt(exp, 10) {
		return false
	}
	now := v.now()
	expAt := time.Unix(exp, 0)
	if !expAt.After(now) || expAt.Sub(now) > MaxBypassLifetime {
		return false
	}
	want := bypassMAC(v.bypassKey, subject, parts[1])
	return hmac.Equal([]byte(want), []byte(parts[2]))
}
