package handlers

import (
	"context"
	"testing"

	"buf.build/gen/go/antinvestor/profile/connectrpc/go/v2/profile/v1/profilev1connect"
	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	aconfig "github.com/antinvestor/service-authentication/apps/default/config"
	"github.com/antinvestor/service-authentication/apps/default/service/models"
	"github.com/antinvestor/service-authentication/apps/default/service/nativecredentials"
	"github.com/antinvestor/service-authentication/apps/default/service/repository"
)

// lookupOnlyProfiles answers GetByContact with a fixed profile.
type lookupOnlyProfiles struct {
	profilev1connect.ProfileServiceClient
	profile *profilev1.ProfileObject
}

func (l lookupOnlyProfiles) GetByContact(
	_ context.Context, _ *profilev1.GetByContactRequest,
) (*profilev1.GetByContactResponse, error) {
	return &profilev1.GetByContactResponse{Data: l.profile}, nil
}

// noExternalIdentities has no linked external identity.
type noExternalIdentities struct {
	repository.ExternalIdentityRepository
}

func (noExternalIdentities) GetByProviderSubject(
	_ context.Context, _, _ string,
) (*models.ExternalIdentity, error) {
	return nil, nil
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

// TestSignInUsesOnlyContactsWhoseLinkWasProven: a contact a person linked
// without proving control of it never signs its profile in; verified and
// service-linked contacts do, and links made before sources were recorded
// do unless the stricter setting is on.
func TestSignInUsesOnlyContactsWhoseLinkWasProven(t *testing.T) {
	const email = "person@sign-in.testing.com"
	testCases := []struct {
		name         string
		verified     bool
		source       string
		strictLegacy bool
		wantSignedIn bool
	}{
		{name: "verified", verified: true, source: "unproven", wantSignedIn: true},
		{name: "linked by a service", source: contactLinkedByService, wantSignedIn: true},
		{name: "linked after verification", source: contactLinkedAfterVerification, wantSignedIn: true},
		{name: "profile service without link sources", wantSignedIn: true},
		{name: "legacy link", source: contactLinkedBeforeSources, wantSignedIn: true},
		{name: "legacy link, strict", source: contactLinkedBeforeSources, strictLegacy: true},
		{name: "no link source, strict", strictLegacy: true},
		{name: "verified legacy link, strict", verified: true, source: contactLinkedBeforeSources,
			strictLegacy: true, wantSignedIn: true},
		{name: "unknown link source", source: "unproven"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			profile := &profilev1.ProfileObject{
				Id:       "p1",
				Type:     profilev1.ProfileType_PERSON,
				Contacts: []*profilev1.ContactObject{linkedContact(t, email, tc.verified, tc.source)},
			}
			h := &AuthServer{
				config:     &aconfig.AuthenticationConfig{SignInRequireVerifiedLegacyContacts: tc.strictLegacy},
				profileCli: lookupOnlyProfiles{profile: profile},

				externalIdentityRepo: noExternalIdentities{},
			}

			contactID, profileID, _, _, err := h.fedcmResolveContact(t.Context(), email)
			nativeProfile, nativeContact, nativeErr := h.resolveNativeProfile(t.Context(), &nativecredentials.Identity{
				Provider: "google", Subject: "s1", Email: email, EmailVerified: true,
			})
			if tc.wantSignedIn {
				require.NoError(t, err)
				assert.Equal(t, "p1", profileID)
				assert.Equal(t, "c-"+email, contactID)
				require.NoError(t, nativeErr)
				assert.Equal(t, "p1", nativeProfile)
				assert.Equal(t, "c-"+email, nativeContact)
				return
			}
			require.ErrorIs(t, err, errContactNotUsableForSignIn)
			require.ErrorIs(t, nativeErr, errContactNotUsableForSignIn)
		})
	}
}
