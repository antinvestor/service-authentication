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

// Bypass for the platform's automated sign-in (the deploy repo's
// tests/e2e/login-email-otp.sh, which drives a headless browser in-cluster
// that cannot solve a managed challenge).
//
// The bypass is honoured only when ALL of these hold:
//
//  1. TURNSTILE_BYPASS_KEY is configured (>= 32 bytes; absent everywhere but
//     the environments that run the automated sign-in).
//  2. The X-Stawi-Turnstile-Bypass header carries
//     "v1.<exp unix seconds>.<base64url HMAC-SHA256>" whose MAC covers the
//     login event id of the form being submitted and the expiry; the expiry
//     is in the future and at most MaxBypassLifetime away.
//  3. The token has not been used before: its MAC is recorded through the
//     ReplayGuard (set-if-absent) until shortly after its expiry.
//  4. The request carries neither CF-Connecting-IP nor CF-Ray.
//
// The HMAC (conditions 2 and 3) is the security boundary: the key lives only
// in the cluster Secret and the operator host that runs the sign-in, and the
// browser only ever sees a token bound to one login event that expires within
// minutes and works once. Condition 4 is defence in depth, not proof of
// origin: it keeps a leaked token from being used from the internet
// (Cloudflare sets both headers on every proxied request and overwrites
// client-supplied values), but anything inside the cluster can reach the edge
// Envoy directly (CoreDNS rewrites the public names to it) and send a request
// without those headers.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strconv"
	"strings"
	"time"

	"github.com/pitabwire/util"
)

const (
	// BypassHeader carries the signed bypass token.
	BypassHeader = "X-Stawi-Turnstile-Bypass"
	// MaxBypassLifetime bounds how far in the future a token may expire.
	MaxBypassLifetime = 10 * time.Minute

	bypassVersion      = "v1"
	bypassDomain       = "stawi-turnstile-bypass/v1"
	minBypassKeyLength = 32
	// bypassReplayPrefix keys used-token records (NATS KV-safe charset; the
	// base64url MAC uses only [-_A-Za-z0-9]).
	bypassReplayPrefix = "auth_turnstile_bypass_"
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

// ReplayGuard records that a value has been used. FirstUse must be atomic
// across replicas (set-if-absent) and report true only for the first caller;
// the record must outlive ttl.
type ReplayGuard interface {
	FirstUse(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

// bypassReplayGrace is how long past its expiry a used token stays recorded.
const bypassReplayGrace = time.Minute

// validBypass checks the token's form, binding, expiry and MAC. It returns
// the MAC and expiry for the replay record.
func (v *Verifier) validBypass(token, subject string) (string, time.Time, bool) {
	if subject == "" || len(v.bypassKey) == 0 {
		return "", time.Time{}, false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != bypassVersion {
		return "", time.Time{}, false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || parts[1] != strconv.FormatInt(exp, 10) {
		return "", time.Time{}, false
	}
	now := v.now()
	expAt := time.Unix(exp, 0)
	if !expAt.After(now) || expAt.Sub(now) > MaxBypassLifetime {
		return "", time.Time{}, false
	}
	want := bypassMAC(v.bypassKey, subject, parts[1])
	if !hmac.Equal([]byte(want), []byte(parts[2])) {
		return "", time.Time{}, false
	}
	return want, expAt, true
}

// useBypass reports whether token is a valid, unused bypass for subject and,
// if so, consumes it. A replay-store error refuses the bypass.
func (v *Verifier) useBypass(ctx context.Context, token, subject string) bool {
	mac, expAt, ok := v.validBypass(token, subject)
	if !ok || v.replay == nil {
		return false
	}
	first, err := v.replay.FirstUse(ctx, bypassReplayPrefix+mac, expAt.Sub(v.now())+bypassReplayGrace)
	if err != nil {
		util.Log(ctx).WithError(err).Error("turnstile bypass replay record failed: bypass refused")
		return false
	}
	return first
}
