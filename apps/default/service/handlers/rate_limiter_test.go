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
	"fmt"
	"sync"
	"testing"
	"time"

	authconfig "github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/pitabwire/frame/v3/cache"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

type RateLimiterTestSuite struct {
	suite.Suite
}

func (s *RateLimiterTestSuite) TestHashIP_Consistent() {
	hash1 := hashIP("192.168.1.1")
	hash2 := hashIP("192.168.1.1")
	s.Equal(hash1, hash2)
}

func (s *RateLimiterTestSuite) TestHashIP_DifferentIPs() {
	hash1 := hashIP("192.168.1.1")
	hash2 := hashIP("192.168.1.2")
	s.NotEqual(hash1, hash2)
}

func (s *RateLimiterTestSuite) TestHashIP_Length() {
	hash := hashIP("10.0.0.1")
	s.Len(hash, 64, "SHA256 hex should be 64 chars")
}

func (s *RateLimiterTestSuite) TestRateLimitBucketKey() {
	now := time.Unix(1_700_000_000, 0).UTC()
	key := rateLimitBucketKey("192.168.1.1", time.Hour, now)
	s.Contains(key, rateLimitCachePrefix)
	// Underscore separator keeps keys NATS JetStream KV-safe (no colon).
	s.NotContains(key, ":")
	s.Contains(key, "_")
}

func (s *RateLimiterTestSuite) TestDefaultLoginRateLimitConfig() {
	cfg := DefaultLoginRateLimitConfig()
	s.Equal(100, cfg.MaxAttempts)
	s.Equal(time.Hour, cfg.Window)
}

func (s *RateLimiterTestSuite) TestRateLimitResult_Fields() {
	result := RateLimitResult{
		Allowed:       true,
		AttemptsUsed:  2,
		AttemptsLeft:  5,
		RetryAfter:    30 * time.Second,
		RetryAfterSec: 30,
	}
	s.True(result.Allowed)
	s.Equal(2, result.AttemptsUsed)
	s.Equal(5, result.AttemptsLeft)
}

func TestRateLimiter(t *testing.T) {
	suite.Run(t, new(RateLimiterTestSuite))
}

func newRateLimitTestServer(t *testing.T, maxAttempts int) *AuthServer {
	t.Helper()
	cacheMan := cache.NewManager()
	cacheMan.AddCache("defaultCache", cache.NewInMemoryCache())
	return &AuthServer{
		config: &authconfig.AuthenticationConfig{
			CacheName: "defaultCache",
		},
		cacheMan: cacheMan,
		loginRateLimitConfig: RateLimitConfig{
			MaxAttempts: maxAttempts,
			Window:      time.Hour,
		},
	}
}

func TestCheckLoginRateLimit_AllowsUntilMaxThenDenies(t *testing.T) {
	t.Parallel()
	h := newRateLimitTestServer(t, 3)
	ctx := context.Background()
	ip := "203.0.113.10"

	for i := 1; i <= 3; i++ {
		result := h.CheckLoginRateLimit(ctx, ip)
		require.True(t, result.Allowed, "attempt %d should be allowed", i)
		require.Equal(t, i, result.AttemptsUsed)
		require.Equal(t, 3-i, result.AttemptsLeft)
	}

	denied := h.CheckLoginRateLimit(ctx, ip)
	require.False(t, denied.Allowed)
	require.Equal(t, 0, denied.AttemptsLeft)
	require.Greater(t, denied.RetryAfterSec, 0)
}

func TestCheckLoginRateLimit_ResetClearsWindow(t *testing.T) {
	t.Parallel()
	h := newRateLimitTestServer(t, 2)
	ctx := context.Background()
	ip := "203.0.113.11"

	require.True(t, h.CheckLoginRateLimit(ctx, ip).Allowed)
	require.True(t, h.CheckLoginRateLimit(ctx, ip).Allowed)
	require.False(t, h.CheckLoginRateLimit(ctx, ip).Allowed)

	h.ResetLoginRateLimit(ctx, ip)

	result := h.CheckLoginRateLimit(ctx, ip)
	require.True(t, result.Allowed)
	require.Equal(t, 1, result.AttemptsUsed)
}

func TestCheckLoginRateLimit_FailClosedWithoutCache(t *testing.T) {
	t.Parallel()
	h := &AuthServer{
		loginRateLimitConfig: DefaultLoginRateLimitConfig(),
	}
	result := h.CheckLoginRateLimit(context.Background(), "203.0.113.12")
	require.False(t, result.Allowed, "missing cache must deny, not fail open")
}

func TestCheckLoginRateLimit_IsolatesKeys(t *testing.T) {
	t.Parallel()
	h := newRateLimitTestServer(t, 1)
	ctx := context.Background()

	require.True(t, h.CheckLoginRateLimit(ctx, "203.0.113.20").Allowed)
	require.False(t, h.CheckLoginRateLimit(ctx, "203.0.113.20").Allowed)
	require.True(t, h.CheckLoginRateLimit(ctx, "203.0.113.21").Allowed,
		"a different IP must have an independent budget")
}

func TestCheckLoginRateLimit_ConcurrentIncrementsDoNotBypassLimit(t *testing.T) {
	t.Parallel()
	const maxAttempts = 20
	const workers = 50

	h := newRateLimitTestServer(t, maxAttempts)
	ctx := context.Background()
	ip := "203.0.113.30"

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		allowed int
		denied  int
	)

	wg.Add(workers)
	for range workers {
		go func() {
			defer wg.Done()
			result := h.CheckLoginRateLimit(ctx, ip)
			mu.Lock()
			if result.Allowed {
				allowed++
			} else {
				denied++
			}
			mu.Unlock()
		}()
	}
	wg.Wait()

	require.Equal(t, maxAttempts, allowed, "exactly MaxAttempts should succeed under contention")
	require.Equal(t, workers-maxAttempts, denied)
}

// A contact's codes are limited whatever address asks for them, and one
// contact at its limit does not stop another on the same address.
func TestTakeCodeSend_LimitsPerContactAcrossAddresses(t *testing.T) {
	t.Parallel()
	h := newRateLimitTestServer(t, 100)
	ctx := t.Context()

	for i := range codesPerContactHour.MaxAttempts {
		require.True(t, h.takeCodeSend(ctx, "contact-a", fmt.Sprintf("203.0.113.%d", i)).Allowed, "code %d", i+1)
	}
	require.False(t, h.takeCodeSend(ctx, "contact-a", "198.51.100.1").Allowed, "a new address must not buy more codes")
	require.True(t, h.takeCodeSend(ctx, "contact-b", "203.0.113.0").Allowed)
}

func TestTakeCodeSend_LimitsPerAddressPerDay(t *testing.T) {
	t.Parallel()
	h := newRateLimitTestServer(t, 100)
	ctx := t.Context()

	for i := range codesPerAddressDay.MaxAttempts {
		require.True(t, h.takeCodeSend(ctx, fmt.Sprintf("contact-%d", i), "203.0.113.40").Allowed, "code %d", i+1)
	}
	require.False(t, h.takeCodeSend(ctx, "contact-new", "203.0.113.40").Allowed)
	require.True(t, h.takeCodeSend(ctx, "contact-new", "203.0.113.41").Allowed, "a refusal by address must not use up the contact")
}

func TestTakeCodeSend_FailClosedWithoutCache(t *testing.T) {
	t.Parallel()
	require.False(t, (&AuthServer{}).takeCodeSend(t.Context(), "contact-a", "203.0.113.50").Allowed)
}
