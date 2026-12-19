package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	client "github.com/ory/hydra-client-go/v25"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/antinvestor/service-authentication/apps/default/service/fedcm"
	"github.com/antinvestor/service-authentication/apps/default/service/handlers/providers"
	"github.com/antinvestor/service-authentication/apps/default/service/hydra"
)

const fedcmRPOrigin = "https://rp.sign-in.testing.com"

// rpHydra knows one OAuth2 client, redirecting to the relying party.
type rpHydra struct{ hydra.Hydra }

func (rpHydra) GetOAuth2Client(_ context.Context, clientID string) (*client.OAuth2Client, error) {
	c := client.NewOAuth2Client()
	c.SetClientId(clientID)
	c.SetRedirectUris([]string{fedcmRPOrigin + "/callback"})
	return c, nil
}

// failingProfiles is a profile service that cannot be reached.
type failingProfiles struct{ oneProfile }

func (failingProfiles) GetById(_ context.Context, _ *profilev1.GetByIdRequest) (*profilev1.GetByIdResponse, error) {
	return nil, errors.New("profile service unavailable")
}

// fedcmSessionCookie signs profile in through FedCM with contactID and
// returns the idp_session cookie written.
func fedcmSessionCookie(t *testing.T, h *AuthServer, profileID, contactID string) []*http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/s/fedcm/verify", nil)
	h.fedcmWriteIdPSession(t.Context(), rec, req, fedcmSignIn{
		profileID: profileID, contactID: contactID, contact: signInEmail,
		contactType: "email", name: "Person", loginEventID: "le1", authMethod: "contact",
	})
	cookies := rec.Result().Cookies()
	require.NotEmpty(t, cookies, "no idp_session cookie was written")
	return cookies
}

// TestFedCMSessionsRecheckTheirContact: every FedCM assertion re-checks the
// contact its session signed in with. The contact is recorded when the
// session is written. A session whose contact no longer signs the profile
// in is refused; one with no contact recorded is refused while legacy links
// are refused, whatever the profile holds; a profile service that cannot
// answer refuses too.
func TestFedCMSessionsRecheckTheirContact(t *testing.T) {
	proven := func() *profilev1.ContactObject {
		return linkedContact(t, signInEmail, true, contactLinkedAfterVerification)
	}
	legacy := func() *profilev1.ContactObject {
		return linkedContact(t, "other@sign-in.testing.com", false, contactLinkedBeforeSources)
	}
	profileWith := func(contacts ...*profilev1.ContactObject) *profilev1.ProfileObject {
		return &profilev1.ProfileObject{Id: "p1", Type: profilev1.ProfileType_PERSON, Contacts: contacts}
	}

	testCases := []struct {
		name        string
		profile     *profilev1.ProfileObject
		contactID   string
		strict      bool
		unreachable bool
		wantStatus  int
	}{
		{name: "its contact still signs in", profile: profileWith(proven(), legacy()),
			contactID: "c-" + signInEmail, strict: true},
		{name: "its contact is a legacy link, strict", profile: profileWith(legacy()),
			contactID: "c-other@sign-in.testing.com", strict: true, wantStatus: http.StatusUnauthorized},
		{name: "its contact is a legacy link", profile: profileWith(legacy()),
			contactID: "c-other@sign-in.testing.com"},
		{name: "its contact left the profile", profile: profileWith(proven()),
			contactID: "c-gone@sign-in.testing.com", strict: true, wantStatus: http.StatusUnauthorized},
		{name: "no contact recorded, a legacy link on the profile, strict", profile: profileWith(proven(), legacy()),
			strict: true, wantStatus: http.StatusUnauthorized},
		{name: "no contact recorded, a legacy link on the profile", profile: profileWith(proven(), legacy())},
		{name: "no contact recorded, only proven links, strict", profile: profileWith(proven()), strict: true,
			wantStatus: http.StatusUnauthorized},
		{name: "no contact recorded, only proven links", profile: profileWith(proven())},
		{name: "profile service unreachable", profile: profileWith(proven()),
			contactID: "c-" + signInEmail, strict: true, unreachable: true,
			wantStatus: http.StatusInternalServerError},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			codec, err := providers.NewStateCodec(bytes.Repeat([]byte{7}, 32))
			require.NoError(t, err)
			h := signInServer(tc.profile, tc.strict, nil)
			if tc.unreachable {
				h.profileCli = failingProfiles{}
			}
			h.fedcmSession = fedcm.NewSessionCodec(codec, "fedcm_idp_session_test")
			h.defaultHydraCli = rpHydra{}

			cookies := fedcmSessionCookie(t, h, "p1", tc.contactID)
			read := httptest.NewRequest(http.MethodPost, "/fedcm/id-assertion", nil)
			for _, c := range cookies {
				read.AddCookie(c)
			}
			session, err := h.fedcmSession.Read(read)
			require.NoError(t, err)
			entry, found := session.Find("p1")
			require.True(t, found)
			assert.Equal(t, tc.contactID, entry.ContactID, "the session does not record its contact")

			status, _ := h.fedcmEntryStillSignsIn(t.Context(), entry)
			assert.Equal(t, tc.wantStatus, status)
			if tc.wantStatus == 0 {
				return
			}

			// The assertion endpoint refuses the session the same way.
			body, _ := json.Marshal(map[string]string{"client_id": "rp", "nonce": "n1", "account_id": "p1"})
			req := httptest.NewRequest(http.MethodPost, "/fedcm/id-assertion", bytes.NewReader(body))
			req.Header.Set("Sec-Fetch-Dest", "webidentity")
			req.Header.Set("Origin", fedcmRPOrigin)
			for _, c := range cookies {
				req.AddCookie(c)
			}
			rec := httptest.NewRecorder()
			require.NoError(t, h.FedCMIdAssertionEndpoint(rec, req))
			assert.Equal(t, tc.wantStatus, rec.Code, rec.Body.String())
		})
	}
}
