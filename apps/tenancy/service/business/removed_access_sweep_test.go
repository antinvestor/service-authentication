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
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseRemovedAccessSweepMode(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{name: "unset", value: "", want: RemovedAccessSweepOff},
		{name: "report", value: "report", want: RemovedAccessSweepReport},
		{name: "apply", value: "apply", want: RemovedAccessSweepApply},
		{name: "off", value: "off", want: RemovedAccessSweepOff},
		{name: "unknown", value: "enforce", want: RemovedAccessSweepOff},
		{name: "different case", value: "Apply", want: RemovedAccessSweepOff},
		{name: "upper case report", value: "REPORT", want: RemovedAccessSweepOff},
		{name: "surrounding space", value: " apply ", want: RemovedAccessSweepOff},
		{name: "trailing newline", value: "report\n", want: RemovedAccessSweepOff},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tt.want, ParseRemovedAccessSweepMode(tt.value))
		})
	}
}
