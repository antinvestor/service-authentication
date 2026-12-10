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

	"github.com/pitabwire/frame/v3/data"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/pitabwire/util"
)

// EventKeyPartitionUpdated is emitted after UpdatePartition commits a change.
// Payload: partition_id, tenant_id, version, changed_keys (property keys set
// or removed, sorted) and changed_fields (name, description, domain).
const EventKeyPartitionUpdated = "tenancy.partition.updated"

// PartitionUpdatedEvent consumes tenancy.partition.updated. It records the
// change; it is the hook for work that must follow a partition change.
type PartitionUpdatedEvent struct{}

func NewPartitionUpdatedEventHandler() fevents.EventI {
	return &PartitionUpdatedEvent{}
}

func (e *PartitionUpdatedEvent) Name() string {
	return EventKeyPartitionUpdated
}

func (e *PartitionUpdatedEvent) PayloadType() any {
	var payloadT map[string]any
	return &payloadT
}

func (e *PartitionUpdatedEvent) Validate(_ context.Context, payload any) error {
	d, ok := payload.(*map[string]any)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *map[string]any got %T", payload)
	}
	m := data.JSONMap(*d)
	if m.GetString("partition_id") == "" {
		return errors.New("partition_id is required")
	}
	return nil
}

func (e *PartitionUpdatedEvent) Execute(ctx context.Context, payload any) error {
	d, ok := payload.(*map[string]any)
	if !ok {
		return fmt.Errorf("invalid payload type, expected *map[string]any got %T", payload)
	}
	m := data.JSONMap(*d)
	util.Log(ctx).WithFields(map[string]any{
		"partition_id":   m.GetString("partition_id"),
		"tenant_id":      m.GetString("tenant_id"),
		"changed_keys":   m["changed_keys"],
		"changed_fields": m["changed_fields"],
	}).Info("partition updated")
	return nil
}
