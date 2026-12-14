// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package javascript

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestExactVersion(t *testing.T) {
	cases := map[string]string{
		"1.2.3":            "1.2.3",
		"=1.2.3":           "1.2.3",
		"v1.2.3":           "1.2.3",
		"=v1.2.3":          "1.2.3",
		" 1.2.3 ":          "1.2.3",
		"1.2.3-beta.1":     "1.2.3-beta.1",
		"1.2.3+build.5":    "1.2.3+build.5",
		"^4.3.4":           "",
		"~1.2.0":           "",
		"4":                "",
		"4.3":              "",
		"4.x":              "",
		"*":                "",
		"":                 "",
		"latest":           "",
		">=1.0.0 <2.0.0":   "",
		"1.0.0 - 2.0.0":    "",
		"1.2.3 || 2.0.0":   "",
		"file:../local":    "",
		"git+https://x/y":  "",
		"npm:other@1.2.3":  "",
		"workspace:*":      "",
		"github:user/repo": "",
		"1.2.3.4":          "",

		// npm's strict semver rejects a numeric part with a leading zero,
		// in the release and in a numeric prerelease identifier, but not in
		// an alphanumeric identifier or in build metadata.
		"01.2.3":      "",
		"1.02.3":      "",
		"1.2.03":      "",
		"v01.2.3":     "",
		"0.0.0":       "0.0.0",
		"10.20.30":    "10.20.30",
		"1.2.3-01":    "",
		"1.2.3-0":     "1.2.3-0",
		"1.2.3-0a":    "1.2.3-0a",
		"1.2.3-rc.01": "",
		"1.2.3-rc.10": "1.2.3-rc.10",
		"1.2.3+001":   "1.2.3+001",
	}
	for spec, want := range cases {
		got, ok := ExactVersion(spec)
		assert.Equal(t, want, got, spec)
		assert.Equal(t, want != "", ok, spec)
	}
}

func TestRangeFloor(t *testing.T) {
	cases := map[string]string{
		// exact and partial versions
		"1.2.3":  "1.2.3",
		"=1.2.3": "1.2.3",
		"v1.2.3": "1.2.3",
		"1.2":    "1.2.0",
		"1":      "1.0.0",
		"1.x":    "1.0.0",
		"1.X":    "1.0.0",
		"1.2.x":  "1.2.0",
		"1.*":    "1.0.0",
		"1.x.x":  "1.0.0",
		// caret and tilde
		"^1.2.3": "1.2.3",
		"^0.2.3": "0.2.3",
		"^1.2":   "1.2.0",
		"^1":     "1.0.0",
		"^1.x":   "1.0.0",
		"~1.2.3": "1.2.3",
		"~1.2":   "1.2.0",
		"~1":     "1.0.0",
		"~>1.2":  "1.2.0",
		// comparators
		">=1.0.0":        "1.0.0",
		">=1.0.0 <2":     "1.0.0",
		">=1.0.0 <2.0.0": "1.0.0",
		"<2.0.0 >=1.5":   "1.5.0",
		">= 1.0.0":       "1.0.0",
		">= 1.0.0 < 2":   "1.0.0",
		"^ 1.2.3":        "1.2.3",
		">1.2.3":         "1.2.4",
		">1.2":           "1.3.0",
		">1":             "2.0.0",
		">=1.0.0 >=1.4":  "1.4.0",
		">=0.0.0":        "0.0.0",
		"1.2.3+build.5":  "1.2.3",
		// hyphen ranges
		"1.0.0 - 2.0.0": "1.0.0",
		"1.2 - 2":       "1.2.0",
		"1 - 2.3.4":     "1.0.0",
		// alternatives
		"^2.0.0 || ^1.4.0":      "1.4.0",
		"1.2.3 || 2.0.0":        "1.2.3",
		"<1.0.0 || >=2":         "",
		"^1.0.0 || latest":      "",
		"^10.0.0 || ^9.1.0":     "9.1.0",
		"1.0.0 - 1.5.0 || ^0.9": "0.9.0",
		// whitespace
		"  ^1.2.3  ": "1.2.3",
		// no floor
		"":                 "",
		"*":                "",
		"x":                "",
		"X":                "",
		"<2.0.0":           "",
		"<=2.0.0":          "",
		"latest":           "",
		"next":             "",
		"beta":             "",
		"file:../local":    "",
		"link:../local":    "",
		"git+https://x/y":  "",
		"https://x/y.tgz":  "",
		"github:user/repo": "",
		"user/repo":        "",
		"npm:other@1.2.3":  "",
		"workspace:*":      "",
		"workspace:^1.2.3": "",
		"catalog:":         "",
		"catalog:react18":  "",
		// prereleases
		"1.2.3-beta.1":        "",
		"^1.2.3-rc.0":         "",
		">=1.0.0-alpha <2":    "",
		"1.0.0-0 - 2.0.0":     "",
		"^1.0.0 || 2.0.0-rc1": "",
		// unsatisfiable
		">=2.0.0 <1.0.0": "",
		">=2.0.0 <2.0.0": "",
		">2.0.0 <=2.0.0": "",
		"2.0.0 - 1.0.0":  "",
		"^1.0.0 >=2":     "",
		"^0.2.3 >=0.3":   "",
		"^0.0.3 >=0.0.4": "",
		"~1.2.3 >=1.3":   "",
		"~1 >=2":         "",
		"1.2.x >=1.3":    "",
		"<*":             "",
		// ceilings that still leave room
		"^1.0.0 >=1.9":   "1.9.0",
		"^0.2.3 >=0.2.9": "0.2.9",
		"^0.x >=0.9":     "0.9.0",
		"~1.2.3 >=1.2.9": "1.2.9",
		"~1 >=1.9":       "1.9.0",
		"<=2.0.0 >=2":    "2.0.0",
		"1.0.0 - 1.0.0":  "1.0.0",
		"1.0.0 - 1":      "1.0.0",
		">=*":            "",
		">=1 *":          "1.0.0",
		// garbage
		"^":                        "",
		">=":                       "",
		"||":                       "",
		"^1.2.3 ||":                "",
		"1.2.3.4":                  "",
		"1..2":                     "",
		"a.b.c":                    "",
		"1.x.3":                    "1.0.0",
		"^^1.2.3":                  "",
		">=<1.2.3":                 "",
		"1.2.3 -":                  "",
		"- 1.2.3":                  "",
		"1 - 2 - 3":                "",
		"01.2.3":                   "",
		"99999999999999999999.0.0": "",
		"\x00":                     "",
	}
	for spec, want := range cases {
		got, ok := RangeFloor(spec)
		assert.Equal(t, want, got, "%q", spec)
		assert.Equal(t, want != "", ok, "%q", spec)
	}
}

// TestPartialVersionWildcardHasNoCeiling: a wildcard matches every version, so
// next and the caret and tilde ceilings report no bound instead of indexing
// before the first part.
func TestPartialVersionWildcardHasNoCeiling(t *testing.T) {
	for _, s := range []string{"*", "x", "X"} {
		p, ok := parsePartial(s)
		if !ok || p.fixed != 0 {
			t.Fatalf("parsePartial(%q) = %+v, %v; want a wildcard", s, p, ok)
		}
		if v, ok := p.next(); ok {
			t.Errorf("%q.next() = %v, true; want no bound", s, v)
		}
		if v, ok := p.caretCeiling(); ok {
			t.Errorf("%q.caretCeiling() = %v, true; want no bound", s, v)
		}
		if v, ok := p.tildeCeiling(); ok {
			t.Errorf("%q.tildeCeiling() = %v, true; want no bound", s, v)
		}
	}
	p, _ := parsePartial("1.2")
	if v, ok := p.next(); !ok || v != (semverTuple{1, 3, 0}) {
		t.Errorf("1.2.next() = %v, %v; want 1.3.0, true", v, ok)
	}
}
