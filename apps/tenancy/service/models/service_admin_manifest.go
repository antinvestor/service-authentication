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

import "github.com/pitabwire/frame/v3/data"

// ServiceAdminManifest stores the admin manifest a service publishes from its
// setup Job (frame.WithAdminRegistration): the wizards the admin console
// renders for it, and the permissions of each procedure they call.
type ServiceAdminManifest struct {
	data.BaseModel
	// Service is the owning service's permission namespace.
	Service string `gorm:"type:varchar(100);uniqueIndex;not null"`
	// Manifest is the common.v1.AdminManifest in its protojson (camelCase) form.
	Manifest data.JSONMap `gorm:"type:jsonb"`
	// Procedures maps each procedure to the permissions it requires.
	Procedures    data.JSONMap `gorm:"type:jsonb"`
	SchemaVersion uint32       `gorm:"not null;default:1"`
	// ContentHash is the sha256 of the canonical manifest and procedures;
	// republishing an unchanged manifest is a no-op.
	ContentHash string `gorm:"type:varchar(64);not null"`
}
