package handlers

import (
	"context"
	"errors"
	"testing"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"connectrpc.com/connect/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
// are revoked, whether the contact moved or stayed. A refused or unusable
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
		wrongCode   bool
		wantProfile string
		wantReclaim bool
		wantSupport bool
	}{
		{name: "moved to a new profile", source: contactLinkedBeforeSources, strict: true,
			reclaimed: reclaimedTo("p2", contactLinkedAfterVerification), wantProfile: "p2", wantReclaim: true},
		{name: "confirmed in place", source: contactLinkedBeforeSources, strict: true,
			reclaimed: reclaimedTo("p1", contactLinkedAfterVerification), wantProfile: "p1", wantReclaim: true},
		{name: "moved, revoking the old sessions fails", source: contactLinkedBeforeSources, strict: true,
			reclaimed: reclaimedTo("p2", contactLinkedAfterVerification), revokeErr: errors.New("hydra down"),
			wantProfile: "p2", wantReclaim: true},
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
					h := signInServer(claimed(tc.source), tc.strict, nil)
					h.profileCli = reclaimingProfiles{
						oneProfile: oneProfile{profile: claimed(tc.source)},
						reclaimed:  tc.reclaimed, err: tc.reclaimErr, requests: &requests,
						wrongCode: tc.wrongCode,
					}
					h.defaultHydraCli = revokingHydra{revoked: &revoked, err: tc.revokeErr}
					h.loginRepo = savedLogins{}
					h.loginEventRepo = savedLoginEvents{}

					profileID, err := signIn(h)
					switch {
					case tc.wrongCode:
						require.Error(t, err)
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
					if tc.wantProfile != "" && tc.wantReclaim {
						assert.Equal(t, []string{"p1"}, revoked, "the old profile's sessions were not revoked")
					} else {
						assert.Empty(t, revoked)
					}
					if !tc.wantReclaim {
						assert.Empty(t, requests, "a refusal other than a legacy link was reclaimed")
						return
					}
					require.Len(t, requests, 1)
					assert.Equal(t, contactID, requests[0].GetContactId())
					assert.Equal(t, "v1", requests[0].GetVerificationId())
				})
			}
		})
	}
}
