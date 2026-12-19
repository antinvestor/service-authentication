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
	store := fedcm.NewRevocationStore(newFakeKV())
	ctx := context.Background()

	require.NoError(t, store.Revoke(ctx, "prof_1", "client_A"))

	revoked, err := store.IsRevoked(ctx, "prof_1", "client_A")
	require.NoError(t, err)
	require.True(t, revoked)
}

func TestRevocation_UnrelatedPairNotRevoked(t *testing.T) {
	store := fedcm.NewRevocationStore(newFakeKV())
	ctx := context.Background()
	require.NoError(t, store.Revoke(ctx, "prof_1", "client_A"))

	revoked, err := store.IsRevoked(ctx, "prof_2", "client_A")
	require.NoError(t, err)
	require.False(t, revoked)

	revoked, err = store.IsRevoked(ctx, "prof_1", "client_B")
	require.NoError(t, err)
	require.False(t, revoked)
}

// valueKV keeps the values it is given.
type valueKV struct{ m map[string]string }

func (v *valueKV) Set(_ context.Context, key, value string, _ time.Duration) error {
	v.m[key] = value
	return nil
}

func (v *valueKV) Get(_ context.Context, key string) (string, bool, error) {
	value, ok := v.m[key]
	return value, ok, nil
}

// TestRevocation_SessionsBefore: entries a profile had before its sessions
// were revoked are signed out for every client, later ones are not, other
// profiles are untouched, and an older mark never replaces a newer one.
func TestRevocation_SessionsBefore(t *testing.T) {
	t.Parallel()
	store := fedcm.NewRevocationStore(&valueKV{m: map[string]string{}})
	ctx := t.Context()
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

	revoked, err := store.EntryRevoked(ctx, "prof_1", at.Add(-time.Hour))
	require.NoError(t, err)
	require.False(t, revoked, "nothing was revoked yet")

	require.NoError(t, store.RevokeSessionsBefore(ctx, "prof_1", at))
	require.NoError(t, store.RevokeSessionsBefore(ctx, "prof_1", at.Add(-time.Minute)), "replaying an older mark")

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

	require.Error(t, store.RevokeSessionsBefore(ctx, "", at))
	require.Error(t, store.RevokeSessionsBefore(ctx, "prof_1", time.Time{}))
}
