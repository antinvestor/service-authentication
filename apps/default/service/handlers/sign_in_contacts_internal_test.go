package handlers

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"connectrpc.com/connect/v2"
	client "github.com/ory/hydra-client-go/v25"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	aconfig "github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/antinvestor/service-authentication/apps/default/service/handlers/providers"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/service/nativecredentials"
	"github.com/antinvestor/service-authentication/apps/default/service/repository"
)

const signInEmail = "person@sign-in.testing.com"

// oneProfile is a profile service holding a single profile: every lookup,
// creation or contact creation answers with it, as the profile service does
// for a contact that already belongs to that profile.
type oneProfile struct {
	profilev1connect.ProfileServiceClient
	profile *profilev1.ProfileObject
}

func (o oneProfile) GetByContact(
	_ context.Context, _ *profilev1.GetByContactRequest,
) (*profilev1.GetByContactResponse, error) {
	return &profilev1.GetByContactResponse{Data: o.profile}, nil
}

func (o oneProfile) GetById(_ context.Context, _ *profilev1.GetByIdRequest) (*profilev1.GetByIdResponse, error) {
	return &profilev1.GetByIdResponse{Data: o.profile}, nil
}

func (o oneProfile) Create(_ context.Context, _ *profilev1.CreateRequest) (*profilev1.CreateResponse, error) {
	return &profilev1.CreateResponse{Data: o.profile}, nil
}

func (o oneProfile) CreateContact(
	_ context.Context, _ *profilev1.CreateContactRequest,
) (*profilev1.CreateContactResponse, error) {
	return &profilev1.CreateContactResponse{Data: &profilev1.ContactObject{Id: "c-" + signInEmail, Detail: signInEmail}}, nil
}

// ReclaimContact refuses, as the profile service does when the contact
// cannot be reclaimed.
func (oneProfile) ReclaimContact(
	_ context.Context, _ *profilev1.ReclaimContactRequest,
) (*profilev1.ReclaimContactResponse, error) {
	return nil, connect.NewError(connect.CodeFailedPrecondition, "the contact cannot be reclaimed")
}

func (o oneProfile) CheckVerification(
	_ context.Context, r *profilev1.CheckVerificationRequest,
) (*profilev1.CheckVerificationResponse, error) {
	return &profilev1.CheckVerificationResponse{Id: r.GetId(), Success: true, CheckAttempts: 1}, nil
}

// externalIdentities holds at most one linked external identity.
type externalIdentities struct {
	repository.ExternalIdentityRepository
	linked *models.ExternalIdentity
}

func (e externalIdentities) GetByProviderSubject(
	_ context.Context, _, _ string,
) (*models.ExternalIdentity, error) {
	return e.linked, nil
}

// firstLogins answers every login lookup with a login that has no profile
// yet, as on a first sign-in by code.
type firstLogins struct {
	repository.LoginRepository
}

func (firstLogins) GetByID(_ context.Context, id string) (*models.Login, error) {
	login := &models.Login{}
	login.ID = id
	return login, nil
}

// errStoreStopped ends a remember-me sign-in once it reaches storage.
var errStoreStopped = errors.New("storage reached")

// rememberedLogins holds the login event a remember-me cookie names.
type rememberedLogins struct {
	repository.LoginEventRepository
	event *models.LoginEvent
}

func (r rememberedLogins) GetByID(_ context.Context, _ string) (*models.LoginEvent, error) {
	return r.event, nil
}

func (rememberedLogins) Create(_ context.Context, _ *models.LoginEvent) error {
	return errStoreStopped
}

func linkedContact(t *testing.T, detail string, verified bool, source string) *profilev1.ContactObject {
	t.Helper()
	c := &profilev1.ContactObject{Id: "c-" + detail, Detail: detail, Verified: verified}
	if source != "" {
		extra, err := structpb.NewStruct(map[string]any{contactLinkSourceKey: source})
		require.NoError(t, err)
		c.Extra = extra
	}
	return c
}

func signInServer(profile *profilev1.ProfileObject, strict bool, linked *models.ExternalIdentity) *AuthServer {
	return &AuthServer{
		config:               &aconfig.AuthenticationConfig{SignInRequireVerifiedLegacyContacts: strict},
		profileCli:           oneProfile{profile: profile},
		externalIdentityRepo: externalIdentities{linked: linked},
		loginRepo:            firstLogins{},
	}
}

// TestSignInUsesOnlyContactsWhoseLinkWasProven: a contact a person linked
// without proving control of it, or a profile that holds no matching
// contact, never signs that profile in, on any sign-in path. Code paths
// answer such a contact exactly like a new one and refuse after the code.
func TestSignInUsesOnlyContactsWhoseLinkWasProven(t *testing.T) {
	testCases := []struct {
		name         string
		verified     bool
		source       string
		strictLegacy bool
		noMatch      bool
		wantSignedIn bool
	}{
		{name: "verified, from a profile service without link sources", verified: true, wantSignedIn: true},
		{name: "verified, without link sources, strict", verified: true, strictLegacy: true, wantSignedIn: true},
		{name: "verified does not make an unknown link usable", verified: true, source: "unproven"},
		{name: "verified does not make a pending link usable", verified: true, source: "pending"},
		{name: "linked by a service", source: contactLinkedByService, wantSignedIn: true},
		{name: "linked after verification", source: contactLinkedAfterVerification, wantSignedIn: true},
		{name: "profile service without link sources", wantSignedIn: true},
		{name: "legacy link", source: contactLinkedBeforeSources, wantSignedIn: true},
		{name: "legacy link, strict", source: contactLinkedBeforeSources, strictLegacy: true},
		{name: "no link source, strict", strictLegacy: true},
		{name: "verified legacy link, strict", verified: true, source: contactLinkedBeforeSources,
			strictLegacy: true},
		{name: "pending link", source: "pending"},
		{name: "unknown link source", source: "unproven"},
		{name: "profile without the contact", source: contactLinkedByService, noMatch: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			detail := signInEmail
			if tc.noMatch {
				detail = "someone-else@sign-in.testing.com"
			}
			profile := &profilev1.ProfileObject{
				Id:       "p1",
				Type:     profilev1.ProfileType_PERSON,
				Contacts: []*profilev1.ContactObject{linkedContact(t, detail, tc.verified, tc.source)},
			}
			wantContact := "c-" + signInEmail

			t.Run("native sign-in", func(t *testing.T) {
				h := signInServer(profile, tc.strictLegacy, nil)
				profileID, contactID, err := h.resolveNativeProfile(t.Context(), &nativecredentials.Identity{
					Provider: "google", Subject: "s1", Email: signInEmail, EmailVerified: true,
				})
				if !tc.wantSignedIn {
					require.ErrorIs(t, err, errContactNotUsableForSignIn)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, "p1", profileID)
				assert.Equal(t, wantContact, contactID)
			})

			t.Run("native sign-in through a linked identity", func(t *testing.T) {
				linked := &models.ExternalIdentity{ProfileID: "p1"}
				h := signInServer(profile, tc.strictLegacy, linked)
				profileID, contactID, err := h.resolveNativeProfile(t.Context(), &nativecredentials.Identity{
					Provider: "google", Subject: "s1", Email: signInEmail, EmailVerified: true,
				})
				if !tc.wantSignedIn {
					require.ErrorIs(t, err, errContactNotUsableForSignIn)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, "p1", profileID)
				assert.Equal(t, wantContact, contactID)
			})

			if !tc.wantSignedIn {
				// The accepted path goes on to store the attempt, which
				// needs the database; the integration suite covers it.
				t.Run("provider callback", func(t *testing.T) {
					h := signInServer(profile, tc.strictLegacy, nil)
					req := httptest.NewRequest("GET", "/callback", nil)
					_, err := h.completeProviderLogin(t.Context(), req, &models.LoginEvent{},
						&providers.AuthenticatedUser{Contact: signInEmail}, "google")
					require.ErrorIs(t, err, errContactNotUsableForSignIn)
				})
			}

			t.Run("FedCM", func(t *testing.T) {
				h := signInServer(profile, tc.strictLegacy, nil)
				contactID, profileID, _, _, err := h.fedcmResolveContact(t.Context(), signInEmail)
				require.NoError(t, err, "the answer must not reveal anything")
				if !tc.wantSignedIn {
					assert.Empty(t, profileID, "answered like a new contact")
					assert.Equal(t, wantContact, contactID)
					_, err = h.fedcmCheckCode(t.Context(), &models.LoginEvent{
						ContactID: contactID, VerificationID: "v1",
					}, "123456")
					require.ErrorIs(t, err, errContactNotUsableForSignIn)
					return
				}
				assert.Equal(t, "p1", profileID)
				assert.Equal(t, wantContact, contactID)
			})

			t.Run("remember-me and session reuse", func(t *testing.T) {
				h := signInServer(profile, tc.strictLegacy, nil)
				h.loginEventRepo = rememberedLogins{event: &models.LoginEvent{
					ClientID: "client-1", ProfileID: "p1", ContactID: wantContact,
				}}
				loginReq := client.NewOAuth2LoginRequestWithDefaults()
				loginReq.SetClient(client.OAuth2Client{ClientId: client.PtrString("client-1")})
				_, err := h.attemptRememberMeLogin(t.Context(), httptest.NewRequest("GET", "/s/login", nil),
					"challenge", loginReq, "old-event")
				skipErr := h.recheckSignInLink(t.Context(), "p1", wantContact)
				if !tc.wantSignedIn {
					require.ErrorIs(t, err, errContactNotUsableForSignIn)
					require.ErrorIs(t, skipErr, errContactNotUsableForSignIn)
					return
				}
				require.NoError(t, skipErr)
				// Past the check, the reuse goes on to store a new event.
				require.ErrorIs(t, err, errStoreStopped)
			})

			t.Run("code sign-in", func(t *testing.T) {
				h := signInServer(profile, tc.strictLegacy, nil)
				if tc.wantSignedIn {
					_, err := h.signInContact(profile, signInEmail)
					require.NoError(t, err)
					return
				}
				// Step 1 answers it like a new contact; after the code the
				// profile the contact belongs to is refused.
				_, err := h.signInContact(profile, signInEmail)
				require.ErrorIs(t, err, errContactNotUsableForSignIn)
				_, err = h.verifyProfileLogin(t.Context(), &models.LoginEvent{
					LoginID: "l1", ContactID: wantContact, VerificationID: "v1",
				}, "123456")
				require.ErrorIs(t, err, errContactNotUsableForSignIn)
			})
		})
	}
}
