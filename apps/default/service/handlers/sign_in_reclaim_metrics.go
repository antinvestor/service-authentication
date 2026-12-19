package handlers

import (
	"context"

	"github.com/pitabwire/frame/v3/telemetry"
	"go.opentelemetry.io/otel/attribute"
)

// Reclaim outcomes counted by contactReclaimsTotal.
const (
	reclaimOutcomeMoved        = "moved"
	reclaimOutcomeKept         = "kept"
	reclaimOutcomeRefused      = "refused"
	reclaimOutcomeNeedsSupport = "needs_support"
)

var (
	signInReclaimMetrics = telemetry.NewBusinessMetrics("service-authentication/sign-in-reclaim")
	// contactReclaimsTotal counts sign-in reclaims of legacy links by
	// outcome. needs_support is a person told to contact support: until
	// support cases are raised automatically, each one is followed up from
	// the audit log entry recorded with it.
	contactReclaimsTotal = signInReclaimMetrics.Counter("sign_in_contact_reclaims_total",
		"Sign-in reclaims of contacts linked without proof, by outcome")
	// reclaimRevocationFailuresTotal counts revocations of a reclaimed-from
	// profile's sessions that could not be done or queued (alert on any).
	reclaimRevocationFailuresTotal = signInReclaimMetrics.Counter("sign_in_contact_reclaim_revocation_failures_total",
		"Sessions of a profile a contact was reclaimed from that could neither be revoked nor queued for revocation")
)

func recordReclaim(ctx context.Context, outcome string) {
	contactReclaimsTotal.Add(ctx, 1, attribute.String("outcome", outcome))
}
