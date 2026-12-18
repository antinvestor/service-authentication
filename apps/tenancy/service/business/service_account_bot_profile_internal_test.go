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
	"testing"

	commonv1 "buf.build/gen/go/antinvestor/common/protocolbuffers/go/common/v1"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/authz"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
)

type recordedGauge struct {
	values map[string]int64
	attrs  map[string]map[attribute.Key]string
}

func (g *recordedGauge) Record(_ context.Context, value int64, attrs ...attribute.KeyValue) {
	set := map[attribute.Key]string{}
	for _, kv := range attrs {
		set[kv.Key] = kv.Value.AsString()
	}
	g.values[set["reason"]] = value
	g.attrs[set["reason"]] = set
}

// Every reason is recorded on every run, so a cleared reason reads 0;
// retired accounts are not counted; the series carry the platform root
// tenancy whoever queued the run.
func TestRecordProfileAuditFindings_RecordsEveryReason(t *testing.T) {
	gauge := &recordedGauge{values: map[string]int64{}, attrs: map[string]map[attribute.Key]string{}}
	audit := &ServiceAccountProfileAudit{Findings: []ServiceAccountProfileFinding{
		{Reason: ProfileFindingNotFound},
		{Reason: ProfileFindingNotFound},
		{Reason: ProfileFindingClientWithoutServiceAccount},
		{Reason: ProfileFindingNotFound, State: int32(commonv1.STATE_DELETED)},
	}}

	recordProfileAuditFindings(context.Background(), gauge, audit)

	require.Len(t, gauge.values, len(profileAuditFindingReasons))
	for _, reason := range profileAuditFindingReasons {
		want := int64(0)
		switch reason {
		case ProfileFindingNotFound:
			want = 2
		case ProfileFindingClientWithoutServiceAccount:
			want = 1
		}
		require.Equal(t, want, gauge.values[reason], reason)
		require.Equal(t, authz.RootTenantID, gauge.attrs[reason]["tenant_id"])
		require.Equal(t, authz.RootPartitionID, gauge.attrs[reason]["partition_id"])
	}
}
