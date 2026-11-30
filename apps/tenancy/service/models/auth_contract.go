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
)

const (
	AuthorizationPolicySchemaVersion = 1

	AuthorizationScopePartitionOnly = "partition_only"
	AuthorizationScopePartitionTree = "partition_tree"
	// AuthorizationScopePartitionDescendants covers the anchor's descendants
	// but not the anchor itself; for service_tenancy it also lets the holder
	// create children of the anchor. Platform-managed: the v2 API cannot set it.
	AuthorizationScopePartitionDescendants = "partition_descendants"

	AuthorizationPolicyPending = "pending"
	AuthorizationPolicyApplied = "applied"
	AuthorizationPolicyFailed  = "failed"
)

// OAuthClientRecipient is the complete set of resource audiences that a
// client may request from the OAuth server. It carries no authorization grant.
type OAuthClientRecipient struct {
	data.BaseModel
	ClientRef        string `gorm:"type:varchar(50);not null;uniqueIndex:idx_oauth_client_recipient,priority:1"`
	ResourceAudience string `gorm:"type:text;not null;uniqueIndex:idx_oauth_client_recipient,priority:2;index"`
}

func (*OAuthClientRecipient) TableName() string { return "oauth_client_recipients" }

// ServiceAccountAuthorizationPolicy tracks desired and applied generations.
// Its child grants and permissions are the authoritative functional-access
// policy; Keto is derived state.
type ServiceAccountAuthorizationPolicy struct {
	data.BaseModel
	ServiceAccountID  string     `gorm:"type:varchar(50);not null;uniqueIndex"`
	SchemaVersion     int32      `gorm:"not null"`
	Generation        int64      `gorm:"not null"`
	AppliedGeneration int64      `gorm:"not null;default:0"`
	Status            string     `gorm:"type:varchar(30);not null;index"`
	RetryCount        int32      `gorm:"not null;default:0"`
	LastErrorCode     string     `gorm:"type:varchar(100)"`
	LastError         string     `gorm:"type:text"`
	NextAttemptAt     *time.Time `gorm:"index"`
	SyncedAt          *time.Time `gorm:"index"`
}

func (*ServiceAccountAuthorizationPolicy) TableName() string {
	return "service_account_authorization_policies"
}

// ServiceAccountAuthorizationGrant applies permissions of one namespace to
// the partitions its scope selects around an anchor partition. The anchor is
// the service account's home partition unless TargetPartitionID names
// another. A targeted or descendants-scoped grant is platform-managed: only
// migrations write it, and v2 API policy replacement leaves it untouched.
type ServiceAccountAuthorizationGrant struct {
	data.BaseModel
	PolicyID          string `gorm:"type:varchar(50);not null;uniqueIndex:idx_authorization_grant_target,priority:1;index"`
	Namespace         string `gorm:"type:varchar(100);not null;uniqueIndex:idx_authorization_grant_target,priority:2"`
	Scope             string `gorm:"type:varchar(30);not null;uniqueIndex:idx_authorization_grant_target,priority:3"`
	TargetPartitionID string `gorm:"type:varchar(50);not null;default:'';uniqueIndex:idx_authorization_grant_target,priority:4"`
}

// PlatformManaged reports whether the grant is outside what the v2 API can
// express, so API policy replacement must keep it.
func (g *ServiceAccountAuthorizationGrant) PlatformManaged() bool {
	return g.TargetPartitionID != "" || g.Scope == AuthorizationScopePartitionDescendants
}

func (*ServiceAccountAuthorizationGrant) TableName() string {
	return "service_account_authorization_grants"
}

type ServiceAccountAuthorizationPermission struct {
	data.BaseModel
	GrantID    string `gorm:"type:varchar(50);not null;uniqueIndex:idx_authorization_permission,priority:1;index"`
	Permission string `gorm:"type:varchar(100);not null;uniqueIndex:idx_authorization_permission,priority:2"`
}

func (*ServiceAccountAuthorizationPermission) TableName() string {
	return "service_account_authorization_permissions"
}

// ServiceAccountAppliedTuple records the exact tuple materialised for a
// policy generation so obsolete relationships can be removed deterministically.
type ServiceAccountAppliedTuple struct {
	data.BaseModel
	PolicyID          string `gorm:"type:varchar(50);not null;index;uniqueIndex:idx_authorization_applied_tuple,priority:1"`
	AppliedGeneration int64  `gorm:"not null;uniqueIndex:idx_authorization_applied_tuple,priority:2"`
	Namespace         string `gorm:"type:varchar(100);not null;uniqueIndex:idx_authorization_applied_tuple,priority:3"`
	Object            string `gorm:"type:varchar(255);not null;uniqueIndex:idx_authorization_applied_tuple,priority:4"`
	Relation          string `gorm:"type:varchar(100);not null;uniqueIndex:idx_authorization_applied_tuple,priority:5"`
	SubjectNamespace  string `gorm:"type:varchar(100);not null;uniqueIndex:idx_authorization_applied_tuple,priority:6"`
	SubjectObject     string `gorm:"type:varchar(255);not null;uniqueIndex:idx_authorization_applied_tuple,priority:7"`
	SubjectRelation   string `gorm:"type:varchar(100);not null;default:'';uniqueIndex:idx_authorization_applied_tuple,priority:8"`
}

func (*ServiceAccountAppliedTuple) TableName() string {
	return "service_account_applied_tuples"
}

// ServiceAccountProfileBinding records which tenant owns a bot profile used
// as a service-account subject. The profile id is the primary key, so a bot
// profile can belong to one tenant only, even under concurrent creates; that
// tenant may bind it in any of its partitions. Bindings are never deleted, so
// a tenant's bot cannot later be claimed by another tenant.
type ServiceAccountProfileBinding struct {
	data.BaseModel
}

func (*ServiceAccountProfileBinding) TableName() string { return "service_account_profile_bindings" }
