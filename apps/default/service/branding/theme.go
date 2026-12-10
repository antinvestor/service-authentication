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

package branding

import (
	"fmt"
	"math"
	"strconv"
)

// Theme is the sign-in page colours derived from a brand's primary colour,
// as plain hex (no CSS colour mixing, which older phone browsers lack), with a
// text colour on each background chosen for contrast.
type Theme struct {
	Primary, Hover, Active, Ring, OnPrimary                     string
	DarkPrimary, DarkHover, DarkActive, DarkRing, DarkOnPrimary string
}

const (
	darkText  = "#111827"
	lightText = "#ffffff"
	// minContrast is WCAG AA for normal text.
	minContrast = 4.5
)

type rgb struct{ r, g, b float64 }

func parseHex(c string) (rgb, bool) {
	c = Colour(c)
	if c == "" {
		return rgb{}, false
	}
	v, err := strconv.ParseUint(c[1:], 16, 32)
	if err != nil {
		return rgb{}, false
	}
	return rgb{float64(v >> 16 & 0xff), float64(v >> 8 & 0xff), float64(v & 0xff)}, true
}

func (c rgb) hex() string {
	clamp := func(v float64) int { return int(math.Round(math.Max(0, math.Min(255, v)))) }
	return fmt.Sprintf("#%02x%02x%02x", clamp(c.r), clamp(c.g), clamp(c.b))
}

// mix is weight of c and the rest of o.
func (c rgb) mix(o rgb, weight float64) rgb {
	return rgb{c.r*weight + o.r*(1-weight), c.g*weight + o.g*(1-weight), c.b*weight + o.b*(1-weight)}
}

func (c rgb) luminance() float64 {
	ch := func(v float64) float64 {
		v /= 255
		if v <= 0.03928 {
			return v / 12.92
		}
		return math.Pow((v+0.055)/1.055, 2.4)
	}
	return 0.2126*ch(c.r) + 0.7152*ch(c.g) + 0.0722*ch(c.b)
}

func contrast(a, b rgb) float64 {
	la, lb := a.luminance(), b.luminance()
	if la < lb {
		la, lb = lb, la
	}
	return (la + 0.05) / (lb + 0.05)
}

// textOn is the readable text colour on bg: white when it reaches AA,
// otherwise whichever of white and near-black contrasts more.
func textOn(bg rgb) string {
	white, dark := rgb{255, 255, 255}, rgb{17, 24, 39}
	if contrast(bg, white) >= minContrast || contrast(bg, white) >= contrast(bg, dark) {
		return lightText
	}
	return darkText
}

func ring(c rgb, alpha float64) string {
	return fmt.Sprintf("rgba(%d, %d, %d, %.2f)", int(c.r), int(c.g), int(c.b), alpha)
}

// ThemeFor derives the page colours from primary; zero when primary is not
// a #rrggbb colour.
func ThemeFor(primary string) Theme {
	p, ok := parseHex(primary)
	if !ok {
		return Theme{}
	}
	black, white := rgb{}, rgb{255, 255, 255}
	hover, active := p.mix(black, 0.85), p.mix(black, 0.72)
	dark := p.mix(white, 0.7)
	darkHover, darkActive := p.mix(white, 0.55), p
	return Theme{
		Primary: p.hex(), Hover: hover.hex(), Active: active.hex(), Ring: ring(p, 0.35), OnPrimary: textOn(p),
		DarkPrimary: dark.hex(), DarkHover: darkHover.hex(), DarkActive: darkActive.hex(),
		DarkRing: ring(dark, 0.45), DarkOnPrimary: textOn(dark),
	}
}
