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

package models

import (
	"time"

	"github.com/pitabwire/frame/v3/data"
	"github.com/pitabwire/frame/v3/tenancy"
)

type LoginSource string

const (
	LoginSourceDirect         LoginSource = "direct"
	LoginSourceGoogle         LoginSource = "google"
	LoginSourceMeta           LoginSource = "facebook"
	LoginSourceServiceAccount LoginSource = "service_account"
	LoginSourceSessionRefresh LoginSource = "session_refresh"
)

type Login struct {
	data.BaseModel
	ProfileID string    `gorm:"type:varchar(255);index"`
	ClientID  string    `gorm:"type:varchar(255);index"`
	Source    string    `gorm:"type:varchar(255)"`
	Locked    time.Time `gorm:"index"`
}

type LoginEvent struct {
	tenancy.UnscopedMarker
	data.BaseModel
	ClientID         string `gorm:"type:varchar(50);index"`
	LoginID          string `gorm:"type:varchar(50);index"`
	LoginChallengeID string `gorm:"type:TEXT;index"`
	VerificationID   string `gorm:"type:varchar(50);index"`
	AccessID         string `gorm:"type:varchar(50);index"`
	ContactID        string `gorm:"type:varchar(50);index"`
	ProfileID        string `gorm:"type:varchar(50);index"`
	SessionID        string `gorm:"type:varchar(50);index"`
	Oauth2SessionID  string `gorm:"type:varchar(250);index"`
	DeviceID         string `gorm:"type:varchar(50);index"`
	Properties       data.JSONMap
	Client           string
	IP               string
	Status           int `gorm:"index"`
	// WorkspaceSelectedAt marks the event consumed by a workspace selection;
	// a login event resumes login through the selector at most once.
	WorkspaceSelectedAt *time.Time
	// FedCMCompletedAt marks the event consumed by a FedCM probe completion;
	// a login event completes through FedCM at most once.
	FedCMCompletedAt *time.Time `gorm:"column:fedcm_completed_at"`
	// FedCMTokenRef is the sha256 of the id_token that completed the event.
	// Its unique index lets one id_token complete one login event.
	FedCMTokenRef *string `gorm:"column:fedcm_token_ref;type:varchar(64);uniqueIndex"`
}

type ExternalIdentity struct {
	data.BaseModel
	ProfileID       string       `gorm:"type:varchar(50);not null;index"`
	Provider        string       `gorm:"type:varchar(32);not null;uniqueIndex:idx_external_identity_provider_subject"`
	ProviderSubject string       `gorm:"type:varchar(255);not null;uniqueIndex:idx_external_identity_provider_subject"`
	EmailAtLink     string       `gorm:"type:varchar(255);index"`
	EmailVerified   bool         `gorm:"index"`
	LastSeenAt      time.Time    `gorm:"index"`
	Properties      data.JSONMap `gorm:"type:jsonb"`
}

// Getters use pointer receivers with nil guards: login handlers thread
// *LoginEvent through error paths that can legitimately carry nil.

func (l *LoginEvent) GetTenantID() string {
	if l == nil {
		return ""
	}
	return l.TenantID
}

func (l *LoginEvent) GetPartitionID() string {
	if l == nil {
		return ""
	}
	return l.PartitionID
}

func (l *LoginEvent) GetProfileID() string {
	if l == nil {
		return ""
	}
	return l.ProfileID
}

func (l *LoginEvent) GetAccessID() string {
	if l == nil {
		return ""
	}
	return l.AccessID
}

func (l *LoginEvent) GetContactID() string {
	if l == nil {
		return ""
	}
	return l.ContactID
}

func (l *LoginEvent) GetSessionID() string {
	if l == nil {
		return ""
	}
	return l.SessionID
}

func (l *LoginEvent) GetDeviceID() string {
	if l == nil {
		return ""
	}
	return l.DeviceID
}

func (l LoginEvent) GetRoles() []string {
	return []string{}
}

type Session struct {
	LoginEventID string `gorm:"type:varchar(50)"`
	ExpiresAt    time.Time
	IssuedAt     time.Time
	ProfileID    string `gorm:"type:varchar(50)"`
	data.BaseModel
}

// FedCMSessionRevocation records that a profile's FedCM sessions added
// before RevokedBefore are signed out, for every client. It is kept in the
// database, not the cache, so it survives restarts and holds across
// replicas; RevokedBefore only ever moves later.
type FedCMSessionRevocation struct {
	tenancy.UnscopedMarker
	data.BaseModel
	ProfileID     string    `gorm:"type:varchar(50);not null;uniqueIndex"`
	RevokedBefore time.Time `gorm:"not null"`
}

// TableName names the FedCM session revocation table.
func (FedCMSessionRevocation) TableName() string { return "fedcm_session_revocations" }
