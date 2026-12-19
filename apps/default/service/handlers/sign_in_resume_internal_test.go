package handlers

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"buf.build/gen/go/antinvestor/device/connectrpc/go/v2/device/v1/devicev1connect"
	devicev1 "buf.build/gen/go/antinvestor/device/protocolbuffers/go/device/v1"
	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	client "github.com/ory/hydra-client-go/v25"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/service/repository"
)

// sessionLoginEvents holds the login event of the session Hydra resumes and
// keeps the events stored after it.
type sessionLoginEvents struct {
	repository.LoginEventRepository
	session         *models.LoginEvent
	stored          *[]*models.LoginEvent
	mostRecentAsked *bool
}

func (s sessionLoginEvents) GetByOauth2SessionID(_ context.Context, _ string) (*models.LoginEvent, error) {
	if s.session == nil {
		return nil, gorm.ErrRecordNotFound
	}
	return s.session, nil
}

// GetMostRecentByProfileID answers with another login event of the
// profile, signed in through another contact.
func (s sessionLoginEvents) GetMostRecentByProfileID(_ context.Context, profileID string) (*models.LoginEvent, error) {
	*s.mostRecentAsked = true
	return &models.LoginEvent{ClientID: "client-1", ProfileID: profileID, ContactID: "c-other"}, nil
}

func (s sessionLoginEvents) Create(_ context.Context, evt *models.LoginEvent) error {
	*s.stored = append(*s.stored, evt)
	return nil
}

// sessionLogins holds the login of the resumed session.
type sessionLogins struct{ firstLogins }

func (sessionLogins) GetByProfileID(_ context.Context, profileID string) (*models.Login, error) {
	login := &models.Login{ProfileID: profileID}
	login.ID = "l1"
	return login, nil
}

// unreachableDevices is a device service that cannot be reached.
type unreachableDevices struct {
	devicev1connect.DeviceServiceClient
}

func (unreachableDevices) Create(_ context.Context, _ *devicev1.CreateRequest) (*devicev1.CreateResponse, error) {
	return nil, errors.New("device service unreachable")
}

// TestResumedSessionsRecheckTheirContact: a login Hydra skips resumes its
// session only while the contact of the session's own login event may still
// sign the profile in. Another login event of the profile is never used.
// With no contact recorded, any usable contact on the profile will do, and
// an unusable contact ahead of a usable one does not refuse it; while legacy
// links are refused, a profile that still holds one is refused.
func TestResumedSessionsRecheckTheirContact(t *testing.T) {
	const firstEmail = "first@sign-in.testing.com"
	testCases := []struct {
		name           string
		first, second  string
		strict         bool
		sessionContact string
		noSession      bool
		wantResumed    bool
	}{
		{name: "session contact proven", first: contactLinkedAfterVerification,
			second: contactLinkedAfterVerification, strict: true, sessionContact: "c-" + signInEmail, wantResumed: true},
		{name: "session contact pending", first: contactLinkedAfterVerification,
			second: "pending", sessionContact: "c-" + signInEmail},
		{name: "session contact legacy, legacy links refused", first: contactLinkedAfterVerification,
			second: contactLinkedBeforeSources, strict: true, sessionContact: "c-" + signInEmail},
		{name: "session contact legacy, legacy links sign in", first: contactLinkedAfterVerification,
			second: contactLinkedBeforeSources, sessionContact: "c-" + signInEmail, wantResumed: true},
		{name: "session contact no longer on the profile", first: contactLinkedAfterVerification,
			second: contactLinkedAfterVerification, sessionContact: "c-gone"},
		{name: "no session contact, first unusable, second usable", first: "pending",
			second: contactLinkedAfterVerification, strict: true, wantResumed: true},
		{name: "no session contact, first legacy, second proven, legacy links refused",
			first: contactLinkedBeforeSources, second: contactLinkedByService, strict: true},
		{name: "no session contact, first legacy, second proven, legacy links sign in",
			first: contactLinkedBeforeSources, second: contactLinkedByService, wantResumed: true},
		{name: "no login event for the session, legacy link held", first: contactLinkedAfterVerification,
			second: contactLinkedBeforeSources, strict: true, noSession: true},
		{name: "no login event for the session, all proven", first: contactLinkedAfterVerification,
			second: contactLinkedByService, strict: true, noSession: true, wantResumed: true},
		{name: "no session contact, none usable", first: "pending",
			second: contactLinkedBeforeSources, strict: true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			profile := &profilev1.ProfileObject{
				Id: "p1", Type: profilev1.ProfileType_PERSON,
				Contacts: []*profilev1.ContactObject{
					linkedContact(t, firstEmail, true, tc.first),
					linkedContact(t, signInEmail, true, tc.second),
				},
			}
			var stored []*models.LoginEvent
			h := signInServer(profile, tc.strict, nil)
			h.loginRepo = sessionLogins{}
			h.deviceCli = unreachableDevices{}
			var session *models.LoginEvent
			if !tc.noSession {
				session = &models.LoginEvent{ClientID: "client-1", ProfileID: "p1", ContactID: tc.sessionContact}
				session.TenantID, session.PartitionID = "t1", "pt1"
			}
			mostRecentAsked := false
			h.loginEventRepo = sessionLoginEvents{session: session, stored: &stored, mostRecentAsked: &mostRecentAsked}
			loginReq := client.NewOAuth2LoginRequestWithDefaults()
			loginReq.SetClient(client.OAuth2Client{ClientId: client.PtrString("client-1")})
			loginReq.SetSessionId("hydra-session")

			resumed, err := h.resumeSkippedLogin(t.Context(), httptest.NewRequest("GET", "/s/login", nil),
				loginReq, "challenge", "p1")
			assert.False(t, mostRecentAsked, "another login event of the profile was used")
			if !tc.wantResumed {
				require.ErrorIs(t, err, errContactNotUsableForSignIn)
				assert.Nil(t, resumed)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, resumed)
			assert.Equal(t, "p1", resumed.ProfileID)
			assert.Equal(t, tc.sessionContact, resumed.ContactID)
			require.Len(t, stored, 1)
			assert.Same(t, resumed, stored[0])
		})
	}
}
