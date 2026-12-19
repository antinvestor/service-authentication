package fedcm_test

import (
	"context"
	"testing"
	"time"

	"github.com/antinvestor/service-authentication/apps/default/service/fedcm"
	"github.com/stretchr/testify/require"
)

type fakeKV struct {
	m map[string]time.Time
}

func newFakeKV() *fakeKV { return &fakeKV{m: map[string]time.Time{}} }
func (f *fakeKV) Set(_ context.Context, key string, _ string, ttl time.Duration) error {
	f.m[key] = time.Now().Add(ttl)
	return nil
}
func (f *fakeKV) Get(_ context.Context, key string) (string, bool, error) {
	exp, ok := f.m[key]
	if !ok {
		return "", false, nil
	}
	if time.Now().After(exp) {
		delete(f.m, key)
		return "", false, nil
	}
	return "1", true, nil
}

func TestRevocation_RevokeThenIsRevoked(t *testing.T) {
	store := fedcm.NewRevocationStore(newFakeKV(), nil)
	ctx := context.Background()

	require.NoError(t, store.Revoke(ctx, "prof_1", "client_A"))

	revoked, err := store.IsRevoked(ctx, "prof_1", "client_A")
	require.NoError(t, err)
	require.True(t, revoked)
}

func TestRevocation_UnrelatedPairNotRevoked(t *testing.T) {
	store := fedcm.NewRevocationStore(newFakeKV(), nil)
	ctx := context.Background()
	require.NoError(t, store.Revoke(ctx, "prof_1", "client_A"))

	revoked, err := store.IsRevoked(ctx, "prof_2", "client_A")
	require.NoError(t, err)
	require.False(t, revoked)

	revoked, err = store.IsRevoked(ctx, "prof_1", "client_B")
	require.NoError(t, err)
	require.False(t, revoked)
}

// latestMarks keeps the latest mark per profile.
type latestMarks struct{ m map[string]time.Time }

func (l *latestMarks) RevokeSessionsBefore(_ context.Context, profileID string, at time.Time) error {
	if at.After(l.m[profileID]) {
		l.m[profileID] = at
	}
	return nil
}

func (l *latestMarks) SessionsRevokedBefore(_ context.Context, profileID string) (time.Time, bool, error) {
	at, ok := l.m[profileID]
	return at, ok, nil
}

// TestRevocation_SessionsBefore: entries a profile had before its sessions
// were revoked are signed out for every client, later ones are not, and
// other profiles are untouched. Without a store for marks, nothing is
// silently allowed.
func TestRevocation_SessionsBefore(t *testing.T) {
	t.Parallel()
	store := fedcm.NewRevocationStore(newFakeKV(), &latestMarks{m: map[string]time.Time{}})
	ctx := t.Context()
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

	revoked, err := store.EntryRevoked(ctx, "prof_1", at.Add(-time.Hour))
	require.NoError(t, err)
	require.False(t, revoked, "nothing was revoked yet")

	require.NoError(t, store.RevokeSessionsBefore(ctx, "prof_1", at))

	tests := []struct {
		name    string
		profile string
		addedAt time.Time
		want    bool
	}{
		{name: "added before", profile: "prof_1", addedAt: at.Add(-time.Nanosecond), want: true},
		{name: "added at the mark", profile: "prof_1", addedAt: at},
		{name: "added after", profile: "prof_1", addedAt: at.Add(time.Second)},
		{name: "another profile", profile: "prof_2", addedAt: at.Add(-time.Hour)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, gerr := store.EntryRevoked(ctx, tt.profile, tt.addedAt)
			require.NoError(t, gerr)
			require.Equal(t, tt.want, got)
		})
	}

	unmarked := fedcm.NewRevocationStore(newFakeKV(), nil)
	require.Error(t, unmarked.RevokeSessionsBefore(ctx, "prof_1", at))
	_, err = unmarked.EntryRevoked(ctx, "prof_1", at)
	require.Error(t, err, "an entry was let through without a store for marks")
}
