// Copyright 2023-2026 Ant Investor Ltd
// Licensed under the Apache License, Version 2.0 (see LICENSE).

package fedcm

import (
	"context"
	"fmt"
	"time"
)

// RevocationTTL is the lifetime of a revocation entry; it matches the hard cap
// of the idp_session cookie so that an attacker with a leaked cookie cannot
// wait out the revocation list.
const RevocationTTL = 90 * 24 * time.Hour

// RevocationKV is the narrow cache contract used by the revocation store.
// It is satisfied by the application's existing cache implementation.
type RevocationKV interface {
	Set(ctx context.Context, key string, value string, ttl time.Duration) error
	Get(ctx context.Context, key string) (string, bool, error)
}

// RevocationStore records (profile_id, client_id) pairs that must be treated
// as signed-out until their TTL elapses.
type RevocationStore struct {
	kv RevocationKV
}

// NewRevocationStore wraps a cache backend.
func NewRevocationStore(kv RevocationKV) *RevocationStore {
	return &RevocationStore{kv: kv}
}

// Revoke records (profileID, clientID) as revoked for RevocationTTL.
func (s *RevocationStore) Revoke(ctx context.Context, profileID, clientID string) error {
	if profileID == "" || clientID == "" {
		return fmt.Errorf("profileID and clientID must be non-empty")
	}
	return s.kv.Set(ctx, revocationKey(profileID, clientID), "1", RevocationTTL)
}

// IsRevoked reports whether (profileID, clientID) has been revoked.
func (s *RevocationStore) IsRevoked(ctx context.Context, profileID, clientID string) (bool, error) {
	_, ok, err := s.kv.Get(ctx, revocationKey(profileID, clientID))
	if err != nil {
		return false, err
	}
	return ok, nil
}

func revocationKey(profileID, clientID string) string {
	return "fedcm:revocation:" + profileID + ":" + clientID
}

// RevokeSessionsBefore records that every idp_session entry for profileID
// added before at is signed out, for every client, for RevocationTTL.
// Entries added later are unaffected. A later mark already recorded is
// kept, so replaying an older mark never shortens it.
func (s *RevocationStore) RevokeSessionsBefore(ctx context.Context, profileID string, at time.Time) error {
	if profileID == "" || at.IsZero() {
		return fmt.Errorf("profileID and time must be set")
	}
	current, ok, err := s.SessionsRevokedBefore(ctx, profileID)
	if err != nil {
		return err
	}
	if ok && !current.Before(at) {
		return nil
	}
	return s.kv.Set(ctx, revokedBeforeKey(profileID), at.UTC().Format(time.RFC3339Nano), RevocationTTL)
}

// SessionsRevokedBefore returns the time before which idp_session entries
// for profileID are signed out, if one was recorded.
func (s *RevocationStore) SessionsRevokedBefore(ctx context.Context, profileID string) (time.Time, bool, error) {
	value, ok, err := s.kv.Get(ctx, revokedBeforeKey(profileID))
	if err != nil || !ok {
		return time.Time{}, false, err
	}
	at, err := time.Parse(time.RFC3339Nano, value)
	if err != nil {
		return time.Time{}, false, fmt.Errorf("revocation mark for %s: %w", profileID, err)
	}
	return at, true, nil
}

// EntryRevoked reports whether entry was added before its profile's
// sessions were revoked.
func (s *RevocationStore) EntryRevoked(ctx context.Context, profileID string, addedAt time.Time) (bool, error) {
	before, ok, err := s.SessionsRevokedBefore(ctx, profileID)
	if err != nil || !ok {
		return false, err
	}
	return addedAt.Before(before), nil
}

func revokedBeforeKey(profileID string) string {
	return "fedcm:revoked_before:" + profileID
}
