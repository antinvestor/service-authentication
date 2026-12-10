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

package branding_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"github.com/pitabwire/frame/v3/cache"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/antinvestor/service-authentication/apps/default/service/branding"
)

func TestFromPartition(t *testing.T) {
	full := map[string]any{
		branding.PropName: "Stawi CV", branding.PropLogoURL: "https://stawicv.com/images/leaf-mark.svg",
		branding.PropPrimary: "#0F8534", branding.PropWebsiteURL: "https://stawicv.com/",
		branding.PropPrivacyURL: "https://stawicv.com/privacy/", branding.PropTermsURL: "https://stawicv.com/terms/",
		branding.PropSupportEmail: "hello@stawicv.com",
	}
	tests := []struct {
		name   string
		pname  string
		domain string
		props  map[string]any
		want   branding.Branding
	}{
		{
			name: "every property", pname: "Stawi Opportunities", props: full,
			want: branding.Branding{
				Name: "Stawi CV", LogoURL: "https://stawicv.com/images/leaf-mark.svg", Primary: "#0f8534",
				WebsiteURL: "https://stawicv.com/", PrivacyURL: "https://stawicv.com/privacy/",
				TermsURL: "https://stawicv.com/terms/", SupportEmail: "hello@stawicv.com",
			},
		},
		{
			name:  "falls back to the partition name, domain, icon, background and support contacts",
			pname: "  Acme\tJobs ", domain: "Acme.example",
			props: map[string]any{
				branding.PropIconURL: "https://acme.example/icon.png", branding.PropBackground: "#112233",
				"support_contacts": map[string]any{"email": "help@acme.example"},
			},
			want: branding.Branding{
				Name: "Acme Jobs", LogoURL: "https://acme.example/icon.png", Primary: "#112233",
				WebsiteURL: "https://acme.example/", SupportEmail: "help@acme.example",
			},
		},
		{
			name: "invalid values are dropped",
			props: map[string]any{
				branding.PropName: strings.Repeat("x", 80), branding.PropLogoURL: "http://insecure.example/logo.png",
				branding.PropPrimary: "green", branding.PropWebsiteURL: "javascript:alert(1)",
				branding.PropPrivacyURL: "https://user:pw@evil.example/", branding.PropTermsURL: "/relative",
				branding.PropSupportEmail: "Help <help@example.com>",
			},
			want: branding.Branding{Name: strings.Repeat("x", 60)},
		},
		{name: "nothing set", want: branding.Branding{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, branding.FromPartition(tt.pname, tt.domain, tt.props))
		})
	}
}

func TestMergeFillsOnlyEmptyFields(t *testing.T) {
	got := branding.Branding{Name: "Stawi CV"}.Merge(branding.Branding{Name: "Platform", TermsURL: "https://p/terms"})
	require.Equal(t, branding.Branding{Name: "Stawi CV", TermsURL: "https://p/terms"}, got)
}

type fakeGetter struct {
	calls int
	p     *tenancyv1.PartitionObject
	err   error
}

func (f *fakeGetter) GetPartition(context.Context, string) (*tenancyv1.PartitionObject, error) {
	f.calls++
	return f.p, f.err
}

func TestResolverCachesAndNeverFails(t *testing.T) {
	ctx := t.Context()
	props, err := structpb.NewStruct(map[string]any{branding.PropName: "Stawi CV", branding.PropPrimary: "#0f8534"})
	require.NoError(t, err)

	t.Run("found: read once, then cached", func(t *testing.T) {
		g := &fakeGetter{p: &tenancyv1.PartitionObject{Id: "p1", Name: "Stawi Opportunities", Properties: props}}
		r := branding.NewResolver(g, cache.NewInMemoryCache(), time.Minute)
		for range 3 {
			require.Equal(t, branding.Branding{Name: "Stawi CV", Primary: "#0f8534"}, r.Partition(ctx, "p1"))
		}
		require.Equal(t, 1, g.calls)
	})
	t.Run("lookup fails: no branding, failure cached", func(t *testing.T) {
		g := &fakeGetter{err: errors.New("permission denied")}
		r := branding.NewResolver(g, cache.NewInMemoryCache(), time.Minute)
		require.Equal(t, branding.Branding{}, r.Partition(ctx, "p1"))
		require.Equal(t, branding.Branding{}, r.Partition(ctx, "p1"))
		require.Equal(t, 1, g.calls)
	})
	t.Run("no partition or no tenancy client", func(t *testing.T) {
		g := &fakeGetter{}
		require.Equal(t, branding.Branding{}, branding.NewResolver(g, nil, 0).Partition(ctx, " "))
		require.Equal(t, 0, g.calls)
		require.Equal(t, branding.Branding{}, branding.NewResolver(nil, nil, 0).Partition(ctx, "p1"))
		var nilResolver *branding.Resolver
		require.Equal(t, branding.Branding{}, nilResolver.Partition(ctx, "p1"))
	})
}

func TestThemeFor(t *testing.T) {
	require.Equal(t, branding.Theme{}, branding.ThemeFor("green"))

	stawi := branding.ThemeFor("#0F8534")
	require.Equal(t, "#0f8534", stawi.Primary)
	require.Equal(t, "#ffffff", stawi.OnPrimary, "white reads on the Stawi green")
	require.Regexp(t, `^#[0-9a-f]{6}$`, stawi.Hover)
	require.Regexp(t, `^#[0-9a-f]{6}$`, stawi.DarkPrimary)
	require.NotEqual(t, stawi.Primary, stawi.Hover)
	require.Equal(t, "#111827", stawi.DarkOnPrimary, "the lighter dark-mode green takes dark text")

	yellow := branding.ThemeFor("#ffd400")
	require.Equal(t, "#111827", yellow.OnPrimary, "a light brand colour gets dark text")
	navy := branding.ThemeFor("#0b1f4d")
	require.Equal(t, "#ffffff", navy.OnPrimary)
	require.Equal(t, "rgba(15, 133, 52, 0.35)", string(stawi.Ring))

	// Hover and pressed shades keep the text at least as readable.
	for _, c := range []string{"#0f8534", "#ffd400", "#8a8a8a", "#1d4ed8", "#0b1f4d", "#ffffff", "#000000"} {
		th := branding.ThemeFor(c)
		for _, mode := range []struct {
			base, on string
			shades   []string
		}{
			{th.Primary, th.OnPrimary, []string{th.Hover, th.Active}},
			{th.DarkPrimary, th.DarkOnPrimary, []string{th.DarkHover, th.DarkActive}},
		} {
			base, ok := branding.ContrastHex(mode.base, mode.on)
			require.True(t, ok)
			for _, shade := range mode.shades {
				got, ok := branding.ContrastHex(shade, mode.on)
				require.True(t, ok)
				require.GreaterOrEqual(t, got+1e-9, base, "%s: %s on %s", c, mode.on, shade)
			}
		}
	}
}

type slowGetter struct {
	calls   atomic.Int32
	release chan struct{}
}

func (g *slowGetter) GetPartition(context.Context, string) (*tenancyv1.PartitionObject, error) {
	g.calls.Add(1)
	<-g.release
	return &tenancyv1.PartitionObject{Name: "Stawi CV"}, nil
}

func TestResolverSharesOneLookupPerPartition(t *testing.T) {
	g := &slowGetter{release: make(chan struct{})}
	r := branding.NewResolver(g, cache.NewInMemoryCache(), time.Minute)
	var wg sync.WaitGroup
	results := make(chan branding.Branding, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results <- r.Partition(t.Context(), "p1")
		}()
	}
	require.Eventually(t, func() bool { return g.calls.Load() == 1 }, time.Second, 5*time.Millisecond)
	close(g.release)
	wg.Wait()
	close(results)
	for b := range results {
		require.Equal(t, "Stawi CV", b.Name)
	}
	require.Equal(t, int32(1), g.calls.Load())
}
