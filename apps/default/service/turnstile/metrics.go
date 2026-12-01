// Copyright 2023-2026 Ant Investor Ltd
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package turnstile

import (
	"context"

	"github.com/pitabwire/frame/v3/telemetry"
	"go.opentelemetry.io/otel/attribute"
)

var (
	turnstileMetrics = telemetry.NewBusinessMetrics("service-authentication/turnstile")
	// checksTotal counts every enabled check by form and outcome.
	checksTotal = turnstileMetrics.Counter("turnstile_checks_total",
		"Turnstile checks on the login forms, by action and outcome")
	// failOpenTotal counts requests admitted unvalidated because siteverify
	// was unreachable (alert on any increase).
	failOpenTotal = turnstileMetrics.Counter("turnstile_fail_open_admissions_total",
		"Login form requests admitted without Turnstile validation because siteverify was unreachable")
)

func recordOutcome(ctx context.Context, action string, outcome Outcome) {
	attrs := []attribute.KeyValue{
		attribute.String("action", action),
		attribute.String("outcome", outcome.String()),
	}
	checksTotal.Add(ctx, 1, attrs...)
	if outcome == OutcomeUnavailableAllowed {
		failOpenTotal.Add(ctx, 1, attribute.String("action", action))
	}
}
