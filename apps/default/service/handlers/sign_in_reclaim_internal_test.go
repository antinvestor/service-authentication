package handlers

import (
	"context"
	"errors"
	"testing"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"connectrpc.com/connect/v2"
	fevents "github.com/pitabwire/frame/v3/events"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/antinvestor/service-authentication/apps/default/service/events"
	"github.com/antinvestor/service-authentication/apps/default/service/hydra"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/service/repository"
)

// reclaimingProfiles is oneProfile whose ReclaimContact answers with
// reclaimed (or err) and records the requests it got.
type reclaimingProfiles struct {
	oneProfile
	reclaimed *profilev1.ProfileObject
	err       error
	requests  *[]*profilev1.ReclaimContactRequest
	// wrongCode makes every code check fail.
	wrongCode bool
}

func (r reclaimingProfiles) CheckVerification(
	ctx context.Context, req *profilev1.CheckVerificationRequest,
) (*profilev1.CheckVerificationResponse, error) {
	if r.wrongCode {
		return &profilev1.CheckVerificationResponse{Id: req.GetId(), Success: false, CheckAttempts: 1}, nil
	}
	return r.oneProfile.CheckVerification(ctx, req)
}

// revokingHydra records whose sessions it was asked to revoke.
type revokingHydra struct {
	hydra.Hydra
	revoked *[]string
	err     error
}

func (r revokingHydra) RevokeSubjectSessions(_ context.Context, subject string) error {
	*r.revoked = append(*r.revoked, subject)
	return r.err
}

func (r reclaimingProfiles) ReclaimContact(
	_ context.Context, req *profilev1.ReclaimContactRequest,
) (*profilev1.ReclaimContactResponse, error) {
	*r.requests = append(*r.requests, req)
	if r.err != nil {
		return nil, r.err
	}
	return &profilev1.ReclaimContactResponse{Data: r.reclaimed}, nil
}

// recordingQueue records the events emitted to it, or refuses them with err.
type recordingQueue struct {
	fevents.Manager
	emitted *[]*events.ContactReclaimedPayload
	err     error
}

func (q recordingQueue) Emit(_ context.Context, name string, payload any) error {
	if q.err != nil {
		return q.err
	}
	if p, ok := payload.(*events.ContactReclaimedPayload); ok && name == events.EventKeyContactReclaimed {
		*q.emitted = append(*q.emitted, p)
	}
	return nil
}

// savedLogins is firstLogins that also saves.
type savedLogins struct{ firstLogins }

func (savedLogins) Update(_ context.Context, _ *models.Login, _ ...string) (int64, error) {
	return 1, nil
}

// savedLoginEvents saves login events.
type savedLoginEvents struct {
	repository.LoginEventRepository
}

func (savedLoginEvents) Update(_ context.Context, _ *models.LoginEvent, _ ...string) (int64, error) {
	return 1, nil
}

// TestSignInReclaimsALegacyLinkAfterTheCode: with legacy links refused, a
// person who checks the code sent to a legacy-linked contact is signed in to
// the profile the profile service gives the contact to, on the login form
// and through FedCM. The verification checked is the one sent. After a
// reclaim, the sessions and tokens of the profile the contact was linked to
// end: queued for the events queue when the contact moved (revoked at once
// only when the queue refuses it), and revoked before the sign-in when it
// stayed, the sign-in being refused and the revocation queued when that
// fails, so no new session precedes it. A refused or unusable
// reclaim refuses the sign-in (one left for support says so), other
// refusals never reclaim, and a wrong code never reaches a reclaim.
func TestSignInReclaimsALegacyLinkAfterTheCode(t *testing.T) {
	contactID := "c-" + signInEmail
	claimed := func(source string) *profilev1.ProfileObject {
		return &profilev1.ProfileObject{
			Id: "p1", Type: profilev1.ProfileType_PERSON,
			Contacts: []*profilev1.ContactObject{
				linkedContact(t, "first@sign-in.testing.com", false, contactLinkedBeforeSources),
				linkedContact(t, signInEmail, false, source),
			},
		}
	}
	reclaimedTo := func(profileID, source string) *profilev1.ProfileObject {
		return &profilev1.ProfileObject{
			Id: profileID, Type: profilev1.ProfileType_PERSON,
			Contacts: []*profilev1.ContactObject{linkedContact(t, signInEmail, true, source)},
		}
	}

	testCases := []struct {
		name        string
		source      string
		strict      bool
		reclaimed   *profilev1.ProfileObject
		reclaimErr  error
		revokeErr   error
		queueErr    error
		wrongCode   bool
		wantProfile string
		wantReclaim bool
		wantSupport bool
		// wantRevoked is whose sessions are revoked during the sign-in;
		// wantQueued, whose revocation is queued.
		wantRevoked []string
		wantQueued  []string
		// wantOtherErr is a refusal that is not about the contact.
		wantOtherErr bool
	}{
		{name: "moved to a new profile", source: contactLinkedBeforeSources, strict: true,
			reclaimed: reclaimedTo("p2", contactLinkedAfterVerification), wantProfile: "p2", wantReclaim: true,
			wantQueued: []string{"p1"}},
		{name: "moved, the queue refuses", source: contactLinkedBeforeSources, strict: true,
			reclaimed: reclaimedTo("p2", contactLinkedAfterVerification), queueErr: errors.New("queue down"),
			wantProfile: "p2", wantReclaim: true, wantRevoked: []string{"p1"}},
		{name: "moved, the queue refuses and revoking fails", source: contactLinkedBeforeSources, strict: true,
			reclaimed: reclaimedTo("p2", contactLinkedAfterVerification), queueErr: errors.New("queue down"),
			revokeErr: errors.New("hydra down"), wantProfile: "p2", wantReclaim: true, wantRevoked: []string{"p1"}},
		{name: "confirmed in place", source: contactLinkedBeforeSources, strict: true,
			reclaimed: reclaimedTo("p1", contactLinkedAfterVerification), wantProfile: "p1", wantReclaim: true,
			wantRevoked: []string{"p1"}},
		{name: "confirmed in place, revoking fails", source: contactLinkedBeforeSources, strict: true,
			reclaimed: reclaimedTo("p1", contactLinkedAfterVerification), revokeErr: errors.New("hydra down"),
			wantReclaim: true, wantRevoked: []string{"p1"}, wantQueued: []string{"p1"}, wantOtherErr: true},
		{name: "confirmed in place, revoking fails and the queue refuses", source: contactLinkedBeforeSources,
			strict: true, reclaimed: reclaimedTo("p1", contactLinkedAfterVerification),
			revokeErr: errors.New("hydra down"), queueErr: errors.New("queue down"),
			wantReclaim: true, wantRevoked: []string{"p1"}, wantOtherErr: true},
		{name: "reclaim refused", source: contactLinkedBeforeSources, strict: true,
			reclaimErr: connect.NewError(connect.CodeFailedPrecondition, "no"), wantReclaim: true},
		{name: "reclaim left for support", source: contactLinkedBeforeSources, strict: true,
			reclaimErr: connect.NewError(connect.CodeFailedPrecondition,
				"the contact cannot be given back automatically; contact support"),
			wantReclaim: true, wantSupport: true},
		{name: "wrong code", source: contactLinkedBeforeSources, strict: true, wrongCode: true,
			reclaimed: reclaimedTo("p2", contactLinkedAfterVerification)},
		{name: "reclaimed contact still not usable", source: contactLinkedBeforeSources, strict: true,
			reclaimed: reclaimedTo("p2", contactLinkedBeforeSources), wantReclaim: true},
		{name: "reclaimed profile without the contact", source: contactLinkedBeforeSources, strict: true,
			reclaimed: &profilev1.ProfileObject{Id: "p2"}, wantReclaim: true},
		{name: "legacy link while legacy links sign in", source: contactLinkedBeforeSources,
			reclaimed: reclaimedTo("p2", contactLinkedAfterVerification), wantProfile: "p1"},
		{name: "pending link", source: "pending", strict: true,
			reclaimed: reclaimedTo("p2", contactLinkedAfterVerification)},
		{name: "unknown link source", source: "unproven", strict: true,
			reclaimed: reclaimedTo("p2", contactLinkedAfterVerification)},
		{name: "proven link", source: contactLinkedAfterVerification, strict: true,
			reclaimed: reclaimedTo("p2", contactLinkedAfterVerification), wantProfile: "p1"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			paths := map[string]func(h *AuthServer) (string, error){
				"code sign-in": func(h *AuthServer) (string, error) {
					return h.verifyProfileLogin(t.Context(), &models.LoginEvent{
						LoginID: "l1", ContactID: contactID, VerificationID: "v1",
					}, "123456")
				},
				"FedCM": func(h *AuthServer) (string, error) {
					return h.fedcmCheckCode(t.Context(), &models.LoginEvent{
						ContactID: contactID, VerificationID: "v1",
					}, "123456")
				},
			}
			for name, signIn := range paths {
				t.Run(name, func(t *testing.T) {
					var requests []*profilev1.ReclaimContactRequest
					var revoked []string
					var queued []*events.ContactReclaimedPayload
					h := signInServer(claimed(tc.source), tc.strict, nil)
					h.profileCli = reclaimingProfiles{
						oneProfile: oneProfile{profile: claimed(tc.source)},
						reclaimed:  tc.reclaimed, err: tc.reclaimErr, requests: &requests,
						wrongCode: tc.wrongCode,
					}
					h.defaultHydraCli = revokingHydra{revoked: &revoked, err: tc.revokeErr}
					h.eventsMan = recordingQueue{emitted: &queued, err: tc.queueErr}
					h.loginRepo = savedLogins{}
					h.loginEventRepo = savedLoginEvents{}

					profileID, err := signIn(h)
					switch {
					case tc.wrongCode:
						require.Error(t, err)
					case tc.wantOtherErr:
						require.Error(t, err)
						require.NotErrorIs(t, err, errContactNotUsableForSignIn)
						assert.Empty(t, profileID)
					case tc.wantProfile == "":
						require.ErrorIs(t, err, errContactNotUsableForSignIn)
						if tc.wantSupport {
							require.ErrorIs(t, err, errContactNeedsSupport)
						} else {
							require.NotErrorIs(t, err, errContactNeedsSupport)
						}
					default:
						require.NoError(t, err)
						assert.Equal(t, tc.wantProfile, profileID)
					}
					assert.Equal(t, tc.wantRevoked, revoked, "sessions revoked during the sign-in")
					var queuedFrom []string
					for _, q := range queued {
						queuedFrom = append(queuedFrom, q.FromProfileID)
						assert.Equal(t, contactID, q.ContactID)
						assert.False(t, q.ReclaimedAt.IsZero())
					}
					assert.Equal(t, tc.wantQueued, queuedFrom, "revocations queued")
					if !tc.wantReclaim {
						assert.Empty(t, requests, "a refusal other than a legacy link was reclaimed")
						return
					}
					require.Len(t, requests, 1)
					assert.Equal(t, contactID, requests[0].GetContactId())
					assert.Equal(t, "v1", requests[0].GetVerificationId())
					assert.Equal(t, "direct", requests[0].GetProperties().AsMap()["src"],
						"a sign-up by code does not say so")
				})
			}
		})
	}
}
