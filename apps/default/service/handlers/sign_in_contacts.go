package handlers

import (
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
// sign that profile in. A verified contact, or one a platform service or
// verification linked, may. A link made before link sources were recorded
// (or reported by a profile service that does not report them yet) may
// unless requireVerifiedLegacy is set. Any other link may not.
func contactUsableForSignIn(c *profilev1.ContactObject, requireVerifiedLegacy bool) bool {
	if c == nil {
		return false
	}
	if c.GetVerified() {
		return true
	}
	source, _ := c.GetExtra().AsMap()[contactLinkSourceKey].(string)
	switch source {
	case contactLinkedByService, contactLinkedAfterVerification:
		return true
	case "", contactLinkedBeforeSources:
		return !requireVerifiedLegacy
	default:
		return false
	}
}

// signInContact finds detail on profile and checks it may sign the profile
// in. It returns nil, nil when the profile holds no such contact.
func (h *AuthServer) signInContact(profile *profilev1.ProfileObject, detail string) (*profilev1.ContactObject, error) {
	if profile == nil {
		return nil, nil
	}
	detail = strings.TrimSpace(detail)
	for _, c := range profile.GetContacts() {
		if !strings.EqualFold(detail, strings.TrimSpace(c.GetDetail())) {
			continue
		}
		requireVerified := h.config != nil && h.config.SignInRequireVerifiedLegacyContacts
		if !contactUsableForSignIn(c, requireVerified) {
			return nil, errContactNotUsableForSignIn
		}
		return c, nil
	}
	return nil, nil
}
