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

// Package branding is how the sign-in pages present the product a person is
// signing in to: its name, logo, colour, a link back to its site and its
// terms and privacy pages. It reads the partition's properties in tenancy,
// the same keys the hosted checkout and billing pages read, so a partition
// is branded once for every hosted page.
package branding

import (
	"context"
	"errors"
	"net/mail"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"github.com/pitabwire/frame/v3/cache"
	"github.com/pitabwire/util"
	"golang.org/x/sync/singleflight"
)

// Partition property keys.
const (
	PropName          = "branding_name"
	PropLogoURL       = "branding_logo_url"
	PropIconURL       = "branding_icon_url"
	PropPrimary       = "branding_primary_colour"
	PropBackground    = "branding_background_colour"
	PropWebsiteURL    = "branding_website_url"
	PropSupportEmail  = "support_email"
	PropPrivacyURL    = "privacy_policy_url"
	PropTermsURL      = "terms_of_service_url"
	maxNameLen        = 60
	maxURLLen         = 500
	negativeCacheTTL  = time.Minute
	defaultBrandTTL   = 5 * time.Minute
	cacheKeyPrefix    = "auth_partition_branding_"
	legacySupportKey  = "support_contacts"
	legacySupportMail = "email"
)

var hexColour = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)

// Branding is what the sign-in pages show. Every field is validated: the
// name is plain text of bounded length, URLs are https, the colour is
// #rrggbb. Empty fields are not shown.
type Branding struct {
	Name         string `json:"name"`
	LogoURL      string `json:"logo_url"`
	Primary      string `json:"primary"`
	WebsiteURL   string `json:"website_url"`
	PrivacyURL   string `json:"privacy_url"`
	TermsURL     string `json:"terms_url"`
	SupportEmail string `json:"support_email"`
}

// Merge fills b's empty fields from fallback.
func (b Branding) Merge(fallback Branding) Branding {
	pick := func(v, f string) string {
		if v != "" {
			return v
		}
		return f
	}
	return Branding{
		Name: pick(b.Name, fallback.Name), LogoURL: pick(b.LogoURL, fallback.LogoURL),
		Primary: pick(b.Primary, fallback.Primary), WebsiteURL: pick(b.WebsiteURL, fallback.WebsiteURL),
		PrivacyURL: pick(b.PrivacyURL, fallback.PrivacyURL), TermsURL: pick(b.TermsURL, fallback.TermsURL),
		SupportEmail: pick(b.SupportEmail, fallback.SupportEmail),
	}
}

// Clean validates every field of b, dropping what is invalid.
func (b Branding) Clean() Branding {
	return Branding{
		Name:         CleanText(b.Name, maxNameLen),
		LogoURL:      HTTPSURL(b.LogoURL),
		Primary:      Colour(b.Primary),
		WebsiteURL:   HTTPSURL(b.WebsiteURL),
		PrivacyURL:   HTTPSURL(b.PrivacyURL),
		TermsURL:     HTTPSURL(b.TermsURL),
		SupportEmail: Email(b.SupportEmail),
	}
}

// FromPartition reads a partition's branding: its branding_* properties,
// its name when it has no branding_name, its domain when it has no
// branding_website_url, and support_contacts.email when it has no
// support_email.
func FromPartition(name, domain string, props map[string]any) Branding {
	str := func(key string) string {
		v, _ := props[key].(string)
		return strings.TrimSpace(v)
	}
	b := Branding{
		Name: str(PropName), LogoURL: str(PropLogoURL), Primary: str(PropPrimary),
		WebsiteURL: str(PropWebsiteURL), PrivacyURL: str(PropPrivacyURL), TermsURL: str(PropTermsURL),
		SupportEmail: str(PropSupportEmail),
	}.Clean()
	if b.Name == "" {
		b.Name = CleanText(name, maxNameLen)
	}
	if b.LogoURL == "" {
		b.LogoURL = HTTPSURL(str(PropIconURL))
	}
	if b.Primary == "" {
		b.Primary = Colour(str(PropBackground))
	}
	if b.WebsiteURL == "" {
		if d := strings.ToLower(strings.TrimSpace(domain)); d != "" {
			b.WebsiteURL = HTTPSURL("https://" + d + "/")
		}
	}
	if b.SupportEmail == "" {
		if sc, ok := props[legacySupportKey].(map[string]any); ok {
			v, _ := sc[legacySupportMail].(string)
			b.SupportEmail = Email(v)
		}
	}
	return b
}

// CleanText is s without control characters, collapsed and cut to max runes.
func CleanText(s string, maxRunes int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r)
	}), " ")
	if r := []rune(s); len(r) > maxRunes {
		s = strings.TrimSpace(string(r[:maxRunes]))
	}
	return s
}

// HTTPSURL is raw when it is an absolute https URL with a host and no
// credentials, "" otherwise.
func HTTPSURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxURLLen {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return ""
	}
	return u.String()
}

// Colour is a #rrggbb colour in lower case, "" otherwise.
func Colour(raw string) string {
	raw = strings.TrimSpace(raw)
	if !hexColour.MatchString(raw) {
		return ""
	}
	return strings.ToLower(raw)
}

// Email is a bare address, "" otherwise.
func Email(raw string) string {
	raw = strings.TrimSpace(raw)
	addr, err := mail.ParseAddress(raw)
	if err != nil || addr.Name != "" || addr.Address != raw || len(raw) > maxURLLen {
		return ""
	}
	return raw
}

// PartitionGetter reads a partition from tenancy.
type PartitionGetter interface {
	GetPartition(ctx context.Context, partitionID string) (*tenancyv1.PartitionObject, error)
}

// Resolver returns a partition's branding, cached in the shared cache. A
// failed lookup is logged, cached briefly and answered with no branding:
// the sign-in page never fails because branding could not be read.
type Resolver struct {
	flight singleflight.Group
	getter PartitionGetter
	cache  cache.Cache[string, cached]
	ttl    time.Duration
}

type cached struct {
	Branding Branding `json:"b"`
}

// NewResolver builds a resolver over getter. raw may be nil (no cache).
func NewResolver(getter PartitionGetter, raw cache.RawCache, ttl time.Duration) *Resolver {
	if ttl <= 0 {
		ttl = defaultBrandTTL
	}
	r := &Resolver{getter: getter, ttl: ttl}
	if raw != nil {
		r.cache = cache.NewGenericCache[string, cached](raw, func(id string) string { return cacheKeyPrefix + id })
	}
	return r
}

// Partition returns partitionID's branding (zero when unknown).
func (r *Resolver) Partition(ctx context.Context, partitionID string) Branding {
	partitionID = strings.TrimSpace(partitionID)
	if r == nil || r.getter == nil || partitionID == "" {
		return Branding{}
	}
	if r.cache != nil {
		if hit, ok, err := r.cache.Get(ctx, partitionID); err == nil && ok {
			return hit.Branding
		}
	}
	// One tenancy read per partition at a time: concurrent misses share it.
	v, _, _ := r.flight.Do(partitionID, func() (any, error) {
		return r.lookup(ctx, partitionID), nil
	})
	b, _ := v.(Branding)
	return b
}

func (r *Resolver) lookup(ctx context.Context, partitionID string) Branding {
	p, err := r.getter.GetPartition(ctx, partitionID)
	if err == nil && p == nil {
		err = errors.New("partition not found")
	}
	if err != nil {
		if ctx.Err() == nil {
			util.Log(ctx).WithError(err).WithField("partition_id", partitionID).
				Warn("branding: partition lookup failed; sign-in pages use the defaults")
			r.store(ctx, partitionID, Branding{}, negativeCacheTTL)
		}
		return Branding{}
	}
	props := map[string]any{}
	if p.GetProperties() != nil {
		props = p.GetProperties().AsMap()
	}
	b := FromPartition(p.GetName(), p.GetDomain(), props)
	r.store(ctx, partitionID, b, r.ttl)
	return b
}

func (r *Resolver) store(ctx context.Context, id string, b Branding, ttl time.Duration) {
	if r.cache == nil {
		return
	}
	if err := r.cache.Set(ctx, id, cached{Branding: b}, ttl); err != nil {
		util.Log(ctx).WithError(err).Debug("branding: cache write failed")
	}
}
