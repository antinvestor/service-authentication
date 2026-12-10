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
	"errors"
	"testing"

	"github.com/pitabwire/frame/v3/security/authorizer"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Only Keto refusing the tuple itself is skipped by the stale delete; every
// other failure is returned so the sync event is retried.
func TestIsUndefinedRelation(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"not found", status.Error(codes.NotFound, "x"), true},
		{"invalid argument", status.Error(codes.InvalidArgument, "x"), true},
		{"wrapped not found", authorizer.NewAuthzServiceError("delete_tuples", status.Error(codes.NotFound, "x")), true},
		{"permission denied", status.Error(codes.PermissionDenied, "x"), false},
		{"unauthenticated", authorizer.NewAuthzServiceError("delete_tuples", status.Error(codes.Unauthenticated, "x")), false},
		{"failed precondition", status.Error(codes.FailedPrecondition, "x"), false},
		{"unavailable", status.Error(codes.Unavailable, "x"), false},
		{"plain", errors.New("boom"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, isUndefinedRelation(tc.err))
		})
	}
}
