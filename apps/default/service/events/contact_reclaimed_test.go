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

package events

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeRevoker struct {
	subjects []string
	err      error
}

func (f *fakeRevoker) RevokeSubjectSessions(_ context.Context, subject string) error {
	f.subjects = append(f.subjects, subject)
	return f.err
}

type fakeFedCM struct {
	marks map[string]time.Time
	err   error
}

func (f *fakeFedCM) RevokeSessionsBefore(_ context.Context, profileID string, at time.Time) error {
	if f.err != nil {
		return f.err
	}
	f.marks[profileID] = at
	return nil
}

func TestContactReclaimedEvent_Validate(t *testing.T) {
	t.Parallel()
	h := NewContactReclaimedEventHandler(nil, nil)
	require.Equal(t, EventKeyContactReclaimed, h.Name())
	_, ok := h.PayloadType().(*ContactReclaimedPayload)
	require.True(t, ok)

	now := time.Now()
	tests := []struct {
		name    string
		payload any
		wantErr bool
	}{
		{name: "valid", payload: &ContactReclaimedPayload{FromProfileID: "p1", ReclaimedAt: now}},
		{name: "wrong type", payload: map[string]any{}, wantErr: true},
		{name: "no profile", payload: &ContactReclaimedPayload{ReclaimedAt: now}, wantErr: true},
		{name: "no time", payload: &ContactReclaimedPayload{FromProfileID: "p1"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := h.Validate(t.Context(), tt.payload)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestContactReclaimedEvent_Execute: the profile's FedCM sessions before the
// reclaim and its Hydra sessions end; a failure of either returns an error
// so the queue redelivers, and a redelivery repeats both safely.
func TestContactReclaimedEvent_Execute(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	payload := &ContactReclaimedPayload{FromProfileID: "p1", ContactID: "c1", ToProfileID: "p2", ReclaimedAt: at}

	tests := []struct {
		name         string
		revokeErr    error
		fedcmErr     error
		noFedCM      bool
		wantErr      bool
		wantSubjects []string
		wantMark     bool
	}{
		{name: "both end", wantSubjects: []string{"p1"}, wantMark: true},
		{name: "no FedCM store", noFedCM: true, wantSubjects: []string{"p1"}},
		{name: "Hydra fails", revokeErr: errors.New("down"), wantErr: true,
			wantSubjects: []string{"p1"}, wantMark: true},
		{name: "FedCM store fails", fedcmErr: errors.New("down"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			revoker := &fakeRevoker{err: tt.revokeErr}
			store := &fakeFedCM{marks: map[string]time.Time{}, err: tt.fedcmErr}
			var h *ContactReclaimedEvent
			if tt.noFedCM {
				h = NewContactReclaimedEventHandler(revoker, nil)
			} else {
				h = NewContactReclaimedEventHandler(revoker, store)
			}
			err := h.Execute(t.Context(), payload)
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				require.NoError(t, h.Execute(t.Context(), payload), "a redelivery")
				tt.wantSubjects = append(tt.wantSubjects, tt.wantSubjects...)
			}
			assert.Equal(t, tt.wantSubjects, revoker.subjects)
			if tt.wantMark {
				assert.Equal(t, at, store.marks["p1"])
			} else {
				assert.Empty(t, store.marks)
			}
		})
	}

	require.Error(t, NewContactReclaimedEventHandler(nil, nil).Execute(t.Context(), payload),
		"an unconfigured handler must not acknowledge the event")
}
