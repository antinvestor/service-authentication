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

package business_test

import (
	"context"
	"testing"

	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"connectrpc.com/connect/v2"
	"connectrpc.com/connect/v2/connectinprocess"
	"github.com/antinvestor/service-authentication/apps/tenancy/service/business"
	"github.com/pitabwire/util"
	"github.com/stretchr/testify/require"
)

type ensureBotProfileServer struct {
	profilev1connect.UnimplementedProfileServiceHandler
	got *profilev1.EnsureBotProfileRequest
	err error
}

func (s *ensureBotProfileServer) EnsureBotProfile(
	_ context.Context, req *profilev1.EnsureBotProfileRequest,
) (*profilev1.EnsureBotProfileResponse, error) {
	s.got = req
	if s.err != nil {
		return nil, s.err
	}
	return &profilev1.EnsureBotProfileResponse{Data: &profilev1.ProfileObject{Id: req.GetId()}, Created: true}, nil
}

func TestProfileServiceBotProfileEnsurer(t *testing.T) {
	require.Nil(t, business.NewProfileServiceBotProfileEnsurer(nil), "no client, no ensurer")

	impl := &ensureBotProfileServer{}
	server := connect.NewServer()
	profilev1connect.RegisterProfileServiceHandler(server, impl)
	cli := profilev1connect.NewProfileServiceClient(connect.NewClient(connectinprocess.New(server)))
	ensurer := business.NewProfileServiceBotProfileEnsurer(cli)

	created, err := ensurer.EnsureBotProfile(t.Context(), "01m9v31fv2a86z6dhm111tgn1d", "service-payment-dodo", "service_payment_dodo")
	require.NoError(t, err)
	require.True(t, created)
	require.Equal(t, "01m9v31fv2a86z6dhm111tgn1d", impl.got.GetId())
	require.Equal(t, "service-payment-dodo", impl.got.GetClientId())
	require.Equal(t, "service_payment_dodo", impl.got.GetName())

	impl.err = connect.NewError(connect.CodeFailedPrecondition, "not a bot")
	_, err = ensurer.EnsureBotProfile(t.Context(), "01m9v31fv2a86z6dhm111tgn1d", "x", "x")
	require.Error(t, err)
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(err))
}

// countingEnsureServer counts EnsureBotProfile calls and answers err.
type countingEnsureServer struct {
	profilev1connect.UnimplementedProfileServiceHandler
	calls int
	err   error
}

func (s *countingEnsureServer) EnsureBotProfile(
	_ context.Context, _ *profilev1.EnsureBotProfileRequest,
) (*profilev1.EnsureBotProfileResponse, error) {
	s.calls++
	return nil, s.err
}

// legacyRefusingEnsureServer answers as a profile service released before
// it admitted the legacy synchronise_partitions id.
type legacyRefusingEnsureServer struct {
	profilev1connect.UnimplementedProfileServiceHandler
	calls int
}

func (s *legacyRefusingEnsureServer) EnsureBotProfile(
	_ context.Context, req *profilev1.EnsureBotProfileRequest,
) (*profilev1.EnsureBotProfileResponse, error) {
	s.calls++
	if req.GetId() == "synchronise_partitions" {
		return nil, connect.NewError(connect.CodeInvalidArgument, "id: value does not match regex pattern")
	}
	return &profilev1.EnsureBotProfileResponse{Data: &profilev1.ProfileObject{Id: req.GetId()}, Created: true}, nil
}

// TestEnsureMissingBotProfiles_ProfileServiceUnavailable checks that a
// profile service answering the same refusal for every id, or an outage
// (Unavailable), is called once per run: the findings all stay (counted by
// the audit gauge) and nothing panics.
func TestEnsureMissingBotProfiles_ProfileServiceUnavailable(t *testing.T) {
	newAudit := func() *business.ServiceAccountProfileAudit {
		return &business.ServiceAccountProfileAudit{Findings: []business.ServiceAccountProfileFinding{
			notFoundFinding(util.IDString(), "svc-a"),
			notFoundFinding(util.IDString(), "svc-b"),
			notFoundFinding(util.IDString(), "svc-c"),
		}}
	}
	clientFor := func(impl profilev1connect.ProfileServiceHandler) business.BotProfileEnsurer {
		server := connect.NewServer()
		profilev1connect.RegisterProfileServiceHandler(server, impl)
		return business.NewProfileServiceBotProfileEnsurer(
			profilev1connect.NewProfileServiceClient(connect.NewClient(connectinprocess.New(server))))
	}

	t.Run("a profile service without EnsureBotProfile", func(t *testing.T) {
		// The embedded Unimplemented handler answers CodeUnimplemented, as a
		// profile service released before EnsureBotProfile does.
		audit := newAudit()
		business.EnsureMissingBotProfiles(t.Context(), audit,
			clientFor(profilev1connect.UnimplementedProfileServiceHandler{}))
		require.Len(t, audit.Findings, 3)
		require.Zero(t, audit.Ensured)
	})

	for _, code := range []connect.Code{
		connect.CodeUnimplemented, connect.CodePermissionDenied, connect.CodeUnauthenticated,
		connect.CodeUnavailable,
	} {
		t.Run("stops after "+code.String(), func(t *testing.T) {
			impl := &countingEnsureServer{err: connect.NewError(code, "refused")}
			audit := newAudit()
			business.EnsureMissingBotProfiles(t.Context(), audit, clientFor(impl))
			require.Equal(t, 1, impl.calls, "a refusal for every id is not repeated per id")
			require.Len(t, audit.Findings, 3)
			require.Zero(t, audit.Ensured)
		})
	}

	t.Run("a profile release that refuses the legacy id does not stop the others", func(t *testing.T) {
		// A profile service released before it admitted the legacy id
		// refuses it with InvalidArgument; that answer is about the id, so
		// the generated ids after it are still ensured.
		impl := &legacyRefusingEnsureServer{}
		audit := &business.ServiceAccountProfileAudit{Findings: []business.ServiceAccountProfileFinding{
			notFoundFinding("synchronise_partitions", "synchronise-partitions"),
			notFoundFinding(util.IDString(), "svc-a"),
			notFoundFinding(util.IDString(), "svc-b"),
		}}
		business.EnsureMissingBotProfiles(t.Context(), audit, clientFor(impl))
		require.Equal(t, 3, impl.calls)
		require.Equal(t, 2, audit.Ensured)
		require.Len(t, audit.Findings, 1)
		require.Equal(t, "synchronise_partitions", audit.Findings[0].ProfileID)
	})

	t.Run("a per-id failure does not stop the others", func(t *testing.T) {
		impl := &countingEnsureServer{err: connect.NewError(connect.CodeFailedPrecondition, "not a bot")}
		audit := newAudit()
		business.EnsureMissingBotProfiles(t.Context(), audit, clientFor(impl))
		require.Equal(t, 3, impl.calls)
		require.Len(t, audit.Findings, 3)
	})
}
