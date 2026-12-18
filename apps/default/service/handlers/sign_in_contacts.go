package handlers

import (
	"context"
	"errors"
	"strings"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
)

// contactLinkSourceKey names, in ContactObject.extra, how the profile
// service linked a contact to its profile.
const contactLinkSourceKey = "link_source"

// Link sources the profile service reports.
const (
	contactLinkedByService         = "service"
	contactLinkedAfterVerification = "verified"
	contactLinkedBeforeSources     = "legacy"
)

// errContactNotUsableForSignIn refuses a profile whose matching contact was
// linked without its owner proving control of it.
var errContactNotUsableForSignIn = errors.New("contact cannot be used to sign in")

// contactUsableForSignIn reports whether a contact found on a profile may
// sign that profile in. The link source decides, never the verified flag
// alone: checking a code marks the contact verified, not the link that put
// it on this profile, so a victim's own sign-in code must not make someone
// else's claim usable.
//
//   - service, verified: the link was proven; usable.
//   - legacy (linked before sources were recorded): usable unless
//     requireVerifiedLegacy is set. Links whose code had been checked were
//     recorded as verified by the profile service's backfill.
//   - no source at all (a profile service that does not report sources
//     yet): usable when verified, otherwise unless requireVerifiedLegacy.
//   - pending or anything else: never.
func contactUsableForSignIn(c *profilev1.ContactObject, requireVerifiedLegacy bool) bool {
	if c == nil {
		return false
	}
	source, reported := c.GetExtra().AsMap()[contactLinkSourceKey].(string)
	switch {
	case !reported:
		return c.GetVerified() || !requireVerifiedLegacy
	case source == contactLinkedByService, source == contactLinkedAfterVerification:
		return true
	case source == contactLinkedBeforeSources:
		return !requireVerifiedLegacy
	default:
		return false
	}
}

// legacyLink reports whether c's link was made before link sources were
// recorded and never proven: a legacy link, or an unverified contact from a
// profile service that does not report sources.
func legacyLink(c *profilev1.ContactObject) bool {
	source, reported := c.GetExtra().AsMap()[contactLinkSourceKey].(string)
	if !reported {
		return !c.GetVerified()
	}
	return source == contactLinkedBeforeSources
}

// signInContact finds detail on profile and checks it may sign the profile
// in. A profile that holds no such contact, or whose contact may not sign
// it in, is refused with errContactNotUsableForSignIn.
func (h *AuthServer) signInContact(profile *profilev1.ProfileObject, detail string) (*profilev1.ContactObject, error) {
	detail = strings.TrimSpace(detail)
	return h.usableContact(profile, func(c *profilev1.ContactObject) bool {
		return strings.EqualFold(detail, strings.TrimSpace(c.GetDetail()))
	})
}

// recheckSignInLink confirms, before an earlier sign-in is reused
// (remember-me, a Hydra session skip), that the profile's contact still may
// sign it in. With no contact recorded, any usable contact on the profile
// will do.
func (h *AuthServer) recheckSignInLink(ctx context.Context, profileID, contactID string) error {
	req := &profilev1.GetByIdRequest{}
	req.SetId(profileID)
	resp, err := h.profileCli.GetById(ctx, req)
	if err != nil {
		return err
	}
	if contactID != "" {
		_, err = h.signInContactByID(resp.GetData(), contactID)
		return err
	}
	return h.anyUsableContact(resp.GetData())
}

// anyUsableContact refuses a profile none of whose contacts may sign it in.
// While legacy links are refused, a profile that still holds one is refused
// too: with no contact recorded, the session may have come through it.
func (h *AuthServer) anyUsableContact(profile *profilev1.ProfileObject) error {
	requireVerified := h.config != nil && h.config.SignInRequireVerifiedLegacyContacts
	usable := false
	for _, c := range profile.GetContacts() {
		if requireVerified && legacyLink(c) {
			return errContactNotUsableForSignIn
		}
		if contactUsableForSignIn(c, requireVerified) {
			usable = true
		}
	}
	if !usable {
		return errContactNotUsableForSignIn
	}
	return nil
}

// signInContactByID is signInContact for a contact named by id.
func (h *AuthServer) signInContactByID(profile *profilev1.ProfileObject, contactID string) (*profilev1.ContactObject, error) {
	return h.usableContact(profile, func(c *profilev1.ContactObject) bool {
		return contactID != "" && c.GetId() == contactID
	})
}

func (h *AuthServer) usableContact(
	profile *profilev1.ProfileObject,
	matches func(*profilev1.ContactObject) bool,
) (*profilev1.ContactObject, error) {
	if profile == nil {
		return nil, errContactNotUsableForSignIn
	}
	requireVerified := h.config != nil && h.config.SignInRequireVerifiedLegacyContacts
	for _, c := range profile.GetContacts() {
		if !matches(c) {
			continue
		}
		if !contactUsableForSignIn(c, requireVerified) {
			return nil, errContactNotUsableForSignIn
		}
		return c, nil
	}
	return nil, errContactNotUsableForSignIn
}
