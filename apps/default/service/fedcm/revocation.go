// Copyright 2023-2026 Ant Investor Ltd
// Licensed under the Apache License, Version 2.0 (see LICENSE).

package fedcm

import (
	"context"
	"errors"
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

// SessionMarks keeps, durably, when each profile's sessions were last
// revoked; the mark only ever moves later.
type SessionMarks interface {
	RevokeSessionsBefore(ctx context.Context, profileID string, at time.Time) error
	SessionsRevokedBefore(ctx context.Context, profileID string) (time.Time, bool, error)
}

// RevocationStore records (profile_id, client_id) pairs that must be treated
// as signed-out until their TTL elapses (in the cache), and profiles whose
// sessions before a time are signed out for every client (in marks).
type RevocationStore struct {
	kv    RevocationKV
	marks SessionMarks
}

// NewRevocationStore wraps a cache backend and the session marks.
func NewRevocationStore(kv RevocationKV, marks SessionMarks) *RevocationStore {
	return &RevocationStore{kv: kv, marks: marks}
}

// WithMarks returns the store keeping session revocation marks in marks.
func (s *RevocationStore) WithMarks(marks SessionMarks) *RevocationStore {
	if s == nil {
		return &RevocationStore{marks: marks}
	}
	return &RevocationStore{kv: s.kv, marks: marks}
}

// Revoke records (profileID, clientID) as revoked for RevocationTTL.
func (s *RevocationStore) Revoke(ctx context.Context, profileID, clientID string) error {
	if s.kv == nil {
		return errors.New("no cache for client revocations")
	}
	if profileID == "" || clientID == "" {
		return fmt.Errorf("profileID and clientID must be non-empty")
	}
	return s.kv.Set(ctx, revocationKey(profileID, clientID), "1", RevocationTTL)
}

// IsRevoked reports whether (profileID, clientID) has been revoked.
func (s *RevocationStore) IsRevoked(ctx context.Context, profileID, clientID string) (bool, error) {
	if s.kv == nil {
		return false, nil
	}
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
// added before at is signed out, for every client. Entries added later are
// unaffected. A later mark already recorded is kept.
func (s *RevocationStore) RevokeSessionsBefore(ctx context.Context, profileID string, at time.Time) error {
	if s.marks == nil {
		return errors.New("no store for session revocation marks")
	}
	return s.marks.RevokeSessionsBefore(ctx, profileID, at)
}

// EntryRevoked reports whether entry was added before its profile's
// sessions were revoked.
func (s *RevocationStore) EntryRevoked(ctx context.Context, profileID string, addedAt time.Time) (bool, error) {
	if s.marks == nil {
		return false, errors.New("no store for session revocation marks")
	}
	before, ok, err := s.marks.SessionsRevokedBefore(ctx, profileID)
	if err != nil || !ok {
		return false, err
	}
	return addedAt.Before(before), nil
}
