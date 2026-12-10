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
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/util"
)

// AdminRegistrationPath is where services publish their admin manifest
// (frame.WithAdminRegistration, setup Job only).
const AdminRegistrationPath = "/_internal/register/admin"

const maxAdminManifestBytes = 256 * 1024

// NewAdminRegistrationHandler accepts admin manifests published by service
// setup Jobs. Like permission registration, the caller must be the internal
// service account that owns the service's permission namespace.
func (prtSrv *TenancyServer) NewAdminRegistrationHandler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		prtSrv.registerAdminManifest(rw, req)
	})
}

func (prtSrv *TenancyServer) registerAdminManifest(rw http.ResponseWriter, req *http.Request) {
	ctx := req.Context()
	logger := util.Log(ctx)

	claims := security.ClaimsFromContext(ctx)
	if claims == nil || !claims.IsInternalSystem() {
		http.Error(rw, "internal service-account token is required", http.StatusForbidden)
		return
	}
	ownerServiceAccountID := serviceAccountIDFromClaims(claims)
	if ownerServiceAccountID == "" {
		http.Error(rw, "service-account identity is required", http.StatusForbidden)
		return
	}

	var registration business.AdminManifestRegistration
	req.Body = http.MaxBytesReader(rw, req.Body, maxAdminManifestBytes)
	decoder := json.NewDecoder(req.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&registration); err != nil {
		http.Error(rw, "invalid request body", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		http.Error(rw, "request body must contain one manifest", http.StatusBadRequest)
		return
	}

	result, err := business.RegisterAdminManifest(ctx, business.AdminManifestRegistryDeps{
		ServiceNamespaceRepo: prtSrv.ServiceNamespaceRepo,
		ServiceAccountRepo:   prtSrv.ServiceAccountRepo,
		AdminManifestRepo:    prtSrv.AdminManifestRepo,
		ClientRepo:           prtSrv.ClientRepo,
		EventsManager:        prtSrv.eventsMan,
	}, ownerServiceAccountID, registration)
	if err != nil {
		switch {
		case errors.Is(err, business.ErrInvalidAdminManifest):
			http.Error(rw, err.Error(), http.StatusBadRequest)
		case errors.Is(err, business.ErrAdminManifestOwner):
			http.Error(rw, "service account cannot register this service's admin manifest", http.StatusForbidden)
		case errors.Is(err, business.ErrAdminManifestNamespaceUnregistered):
			http.Error(rw, err.Error(), http.StatusConflict)
		default:
			logger.WithError(err).Error("failed to register admin manifest")
			http.Error(rw, "internal error", http.StatusInternalServerError)
		}
		return
	}

	logger.WithFields(map[string]any{
		"service":            registration.Service,
		"service_account_id": ownerServiceAccountID,
		"created":            result.Created,
		"changed":            result.Changed,
	}).Info("admin manifest registered")
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusOK)
	if err = json.NewEncoder(rw).Encode(map[string]any{
		"registered": true,
		"created":    result.Created,
		"changed":    result.Changed,
	}); err != nil {
		logger.WithError(err).Warn("failed to encode admin registration response")
	}
}
