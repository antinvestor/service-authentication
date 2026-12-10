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

package repository

import (
	"context"

	"github.com/pitabwire/frame/v3/security"
	"github.com/pitabwire/frame/v3/tenancy"
)

// PlatformScope returns ctx for a read or write the caller is already
// authorised for that must reach rows outside its own tenancy (platform-wide
// registries, a partition an operator acts on).
//
// security.SkipTenancyChecksOnClaims alone is not enough on the request path:
// the Connect claims interceptor has already bound the caller's tenancy
// claims, and the bound claims win over the skip flag. This rebinds explicit
// Skip claims as well.
func PlatformScope(ctx context.Context) context.Context {
	return tenancy.WithSkipEnforcement(security.SkipTenancyChecksOnClaims(ctx))
}
