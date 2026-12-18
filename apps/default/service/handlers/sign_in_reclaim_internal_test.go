package handlers

import (
	"context"
	"testing"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"connectrpc.com/connect/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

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
// and through FedCM. The verification checked is the one sent. A refused or
// unusable reclaim refuses the sign-in, and other refusals never reclaim.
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
		wantProfile string
		wantReclaim bool
	}{
		{name: "moved to a new profile", source: contactLinkedBeforeSources, strict: true,
			reclaimed: reclaimedTo("p2", contactLinkedAfterVerification), wantProfile: "p2", wantReclaim: true},
		{name: "confirmed in place", source: contactLinkedBeforeSources, strict: true,
			reclaimed: reclaimedTo("p1", contactLinkedAfterVerification), wantProfile: "p1", wantReclaim: true},
		{name: "reclaim refused", source: contactLinkedBeforeSources, strict: true,
			reclaimErr: connect.NewError(connect.CodeFailedPrecondition, "no"), wantReclaim: true},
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
					h := signInServer(claimed(tc.source), tc.strict, nil)
					h.profileCli = reclaimingProfiles{
						oneProfile: oneProfile{profile: claimed(tc.source)},
						reclaimed:  tc.reclaimed, err: tc.reclaimErr, requests: &requests,
					}
					h.loginRepo = savedLogins{}
					h.loginEventRepo = savedLoginEvents{}

					profileID, err := signIn(h)
					if tc.wantProfile == "" {
						require.ErrorIs(t, err, errContactNotUsableForSignIn)
					} else {
						require.NoError(t, err)
						assert.Equal(t, tc.wantProfile, profileID)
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
