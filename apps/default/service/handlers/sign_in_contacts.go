package handlers

import (
	"context"
	"errors"
	"fmt"
	"strings"

	profilev1 "buf.build/gen/go/antinvestor/profile/protocolbuffers/go/profile/v1"
	"connectrpc.com/connect/v2"
	"github.com/pitabwire/util"
	"google.golang.org/protobuf/types/known/structpb"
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

// errContactNeedsSupport refuses a checked contact the profile service could
// not give back on proof alone; the person is sent to support. It is an
// errContactNotUsableForSignIn.
var errContactNeedsSupport = fmt.Errorf(
	"%w: we could not confirm this contact automatically, please contact support", errContactNotUsableForSignIn)

// reclaimNeedsSupport is how the profile service says a reclaim was refused
// for support to resolve.
const reclaimNeedsSupport = "contact support"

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
	_, err = h.usableContact(resp.GetData(), func(*profilev1.ContactObject) bool { return true })
	return err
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

// signInAfterCode returns the profile a checked code signs in: the profile
// the contact belongs to when it may sign that profile in. A legacy link
// that requireVerifiedLegacy refuses is reclaimed instead: the profile
// service gives the contact to the person who has just checked the code,
// either confirming the link where it is (the profile was created with the
// contact, or holds no other) or moving it to a new profile for them. Any
// other refusal stands.
func (h *AuthServer) signInAfterCode(
	ctx context.Context,
	profile *profilev1.ProfileObject,
	contactID, verificationID string,
	properties *structpb.Struct,
) (string, error) {
	if _, err := h.signInContactByID(profile, contactID); err == nil {
		return profile.GetId(), nil
	}
	if !h.reclaimable(profile, contactID) || verificationID == "" {
		return "", errContactNotUsableForSignIn
	}
	resp, err := h.profileCli.ReclaimContact(ctx, &profilev1.ReclaimContactRequest{
		ContactId:      contactID,
		VerificationId: verificationID,
		Properties:     properties,
	})
	if err != nil {
		util.Log(ctx).WithError(err).WithField("contact_id", contactID).
			Warn("sign-in refused: the contact could not be reclaimed")
		if connect.CodeOf(err) == connect.CodeFailedPrecondition && strings.Contains(err.Error(), reclaimNeedsSupport) {
			return "", errContactNeedsSupport
		}
		return "", errContactNotUsableForSignIn
	}
	if _, err = h.signInContactByID(resp.GetData(), contactID); err != nil {
		return "", err
	}
	// Whoever signed in to the profile the contact was linked to may have
	// come through that link: their sessions and tokens end.
	if revokeErr := h.defaultHydraCli.RevokeSubjectSessions(ctx, profile.GetId()); revokeErr != nil {
		util.Log(ctx).WithError(revokeErr).WithField("profile_id", profile.GetId()).
			Error("audit: sessions of a profile a contact was reclaimed from could not be revoked")
	}
	util.Log(ctx).WithFields(map[string]any{
		"contact_id":      contactID,
		"from_profile_id": profile.GetId(),
		"profile_id":      resp.GetData().GetId(),
	}).Info("audit: sign-in reclaimed a contact whose link was never proven")
	return resp.GetData().GetId(), nil
}

// reclaimable reports whether the contact is on the profile by a legacy link
// that sign-in refuses: the only refusal a checked code can lift.
func (h *AuthServer) reclaimable(profile *profilev1.ProfileObject, contactID string) bool {
	if h.config == nil || !h.config.SignInRequireVerifiedLegacyContacts || contactID == "" {
		return false
	}
	for _, c := range profile.GetContacts() {
		if c.GetId() == contactID {
			source, _ := c.GetExtra().AsMap()[contactLinkSourceKey].(string)
			return source == contactLinkedBeforeSources
		}
	}
	return false
}
