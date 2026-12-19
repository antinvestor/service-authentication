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
	"fmt"
	"strings"
	"time"

	"github.com/pitabwire/util"
)

// EventKeyContactReclaimed is emitted when sign-in reclaims a contact from a
// profile it had been linked to without proof. Its handler ends that
// profile's sessions. It runs on the shared events queue, so a failure is
// redelivered until it succeeds, apart from the browser request that caused
// it.
const EventKeyContactReclaimed = "auth.contact_reclaimed.revoke"

// ContactReclaimedPayload is the wire payload for EventKeyContactReclaimed.
type ContactReclaimedPayload struct {
	// FromProfileID is the profile whose sessions end.
	FromProfileID string `json:"from_profile_id"`
	ContactID     string `json:"contact_id"`
	ToProfileID   string `json:"to_profile_id"`
	// ReclaimedAt bounds the FedCM sessions that end: those added before it.
	ReclaimedAt time.Time `json:"reclaimed_at"`
}

// SessionRevoker ends a subject's Hydra login and consent sessions.
type SessionRevoker interface {
	RevokeSubjectSessions(ctx context.Context, subject string) error
}

// FedCMSessionRevoker signs out a profile's FedCM sessions added before a
// time.
type FedCMSessionRevoker interface {
	RevokeSessionsBefore(ctx context.Context, profileID string, at time.Time) error
}

// ContactReclaimedEvent ends the sessions of a profile a contact was
// reclaimed from.
type ContactReclaimedEvent struct {
	hydra SessionRevoker
	fedcm FedCMSessionRevoker
}

// NewContactReclaimedEventHandler constructs the queue consumer. fedcm may be
// nil when no FedCM revocation store is configured.
func NewContactReclaimedEventHandler(hydra SessionRevoker, fedcm FedCMSessionRevoker) *ContactReclaimedEvent {
	return &ContactReclaimedEvent{hydra: hydra, fedcm: fedcm}
}

// Name implements fevents.EventI.
func (e *ContactReclaimedEvent) Name() string { return EventKeyContactReclaimed }

// PayloadType implements fevents.EventI.
func (e *ContactReclaimedEvent) PayloadType() any { return &ContactReclaimedPayload{} }

// Validate implements fevents.EventI.
func (e *ContactReclaimedEvent) Validate(_ context.Context, payload any) error {
	p, ok := payload.(*ContactReclaimedPayload)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *ContactReclaimedPayload got %T", payload)
	}
	if strings.TrimSpace(p.FromProfileID) == "" || p.ReclaimedAt.IsZero() {
		return errors.New("payload requires from_profile_id and reclaimed_at")
	}
	return nil
}

// Execute implements fevents.EventI. Both steps are idempotent, so a
// redelivery after a partial failure repeats them safely. An error is
// returned so the queue redelivers.
func (e *ContactReclaimedEvent) Execute(ctx context.Context, payload any) error {
	p, ok := payload.(*ContactReclaimedPayload)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *ContactReclaimedPayload got %T", payload)
	}
	if e == nil || e.hydra == nil {
		return errors.New("contact reclaimed handler not configured")
	}
	log := util.Log(ctx).WithFields(map[string]any{
		"from_profile_id": p.FromProfileID,
		"contact_id":      p.ContactID,
		"profile_id":      p.ToProfileID,
	})
	if e.fedcm != nil {
		if err := e.fedcm.RevokeSessionsBefore(ctx, p.FromProfileID, p.ReclaimedAt); err != nil {
			log.WithError(err).Warn("audit: FedCM sessions of a profile a contact was reclaimed from not yet revoked")
			return fmt.Errorf("revoke FedCM sessions: %w", err)
		}
	}
	if err := e.hydra.RevokeSubjectSessions(ctx, p.FromProfileID); err != nil {
		log.WithError(err).Warn("audit: sessions of a profile a contact was reclaimed from not yet revoked")
		return fmt.Errorf("revoke sessions: %w", err)
	}
	log.Info("audit: sessions of a profile a contact was reclaimed from were revoked")
	return nil
}
