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

package business

import (
	"context"
	"errors"
	"fmt"

	"github.com/antinvestor/service-authentication/apps/tenancy/service/events"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/repository"
	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/util"
	"gorm.io/gorm"
)

func ReQueueClientsForHydraSync(
	ctx context.Context,
	clientRepo repository.ClientRepository,
	eventsMan fevents.Manager,
	query *data.SearchQuery,
) error {
	jobResult, err := clientRepo.Search(ctx, query)
	if err != nil {
		return err
	}
	for {
		result, ok := jobResult.ReadResult(ctx)
		if !ok {
			return nil
		}
		if result.IsError() {
			return result.Error()
		}
		for _, client := range result.Item() {
			if emitErr := eventsMan.Emit(ctx, events.EventKeyClientSynchronization, data.JSONMap{"id": client.GetID()}); emitErr != nil {
				return emitErr
			}
		}
	}
}

// maxPendingHydraRemovals caps the soft-deleted clients re-queued per sync.
const maxPendingHydraRemovals = 500

// ReQueueDeletedClientsForHydraRemoval queues removal of every soft-deleted
// client whose Hydra client is not yet confirmed gone. A removal finalised in
// the setup Job (which never runs the events queue), or whose queueing
// failed, is completed here by the periodic /_internal/sync/clients run.
func ReQueueDeletedClientsForHydraRemoval(
	ctx context.Context,
	clientRepo repository.ClientRepository,
	eventsMan fevents.Manager,
) error {
	pending, err := clientRepo.ListPendingHydraRemoval(ctx, maxPendingHydraRemovals)
	if err != nil {
		return fmt.Errorf("list clients pending Hydra removal: %w", err)
	}
	for _, client := range pending {
		if emitErr := eventsMan.Emit(ctx, events.EventKeyClientSynchronization, data.JSONMap{"id": client.GetID()}); emitErr != nil {
			return emitErr
		}
	}
	return nil
}

func ReQueueServiceAccountPolicies(
	ctx context.Context,
	serviceAccountRepo repository.ServiceAccountRepository,
	policyRepo repository.ServiceAccountAuthorizationPolicyRepository,
	eventsMan fevents.Manager,
	query *data.SearchQuery,
) error {
	jobResult, err := serviceAccountRepo.Search(ctx, query)
	if err != nil {
		return err
	}
	for {
		result, ok := jobResult.ReadResult(ctx)
		if !ok {
			return nil
		}
		if result.IsError() {
			return result.Error()
		}
		for _, serviceAccount := range result.Item() {
			policy, policyErr := policyRepo.GetByServiceAccountID(ctx, serviceAccount.GetID())
			if policyErr != nil {
				// A service account without a normalised policy has nothing to
				// reconcile; skipping it keeps one stray row from aborting the
				// repair of every other account.
				if errors.Is(policyErr, gorm.ErrRecordNotFound) {
					util.Log(ctx).WithField("service_account_id", serviceAccount.GetID()).
						Warn("service account has no authorization policy — skipping reconciliation")
					continue
				}
				return policyErr
			}
			if emitErr := eventsMan.Emit(ctx, events.EventKeyAuthzServiceAccountSync, data.JSONMap{
				"id":         serviceAccount.GetID(),
				"generation": policy.Policy.Generation,
				"reason":     "periodic_repair",
			}); emitErr != nil {
				return emitErr
			}
		}
	}
}
