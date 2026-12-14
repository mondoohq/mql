// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package javascript

import (
	"regexp"
	"strconv"
	"strings"
)

// exactVersionSpec matches a dependency spec that names exactly one version:
// a full semver version, optionally written with a leading "=" or "v", as npm
// accepts it. Anything else is a range, a dist-tag, a URL or a path.
var exactVersionSpec = regexp.MustCompile(`^=?v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$`)

// ExactVersion returns the one version an npm dependency spec pins. It accepts
// "1.2.3", "=1.2.3" and "v1.2.3" (with optional prerelease and build metadata)
// and reports false for any spec that allows more than one version or names no
// version at all: "^4.3.4", "~1.2.0", "4", "4.x", "*", "latest", "file:..",
// "git+https://..". As npm's strict semver does, it also reports false for a
// version with a leading zero in a release part ("01.2.3") or in a numeric
// prerelease identifier ("1.2.3-rc.01"); build metadata may have them.
func ExactVersion(spec string) (string, bool) {
	m := exactVersionSpec.FindStringSubmatch(strings.TrimSpace(spec))
	if m == nil {
		return "", false
	}
	version := m[1]
	release, prerelease, _ := strings.Cut(strings.SplitN(version, "+", 2)[0], "-")
	for _, part := range strings.Split(release, ".") {
		if hasLeadingZero(part) {
			return "", false
		}
	}
	if prerelease != "" {
		for _, id := range strings.Split(prerelease, ".") {
			if hasLeadingZero(id) {
				return "", false
			}
		}
	}
	return version, true
}

// hasLeadingZero reports whether a numeric version identifier has a leading
// zero, which semver does not allow. "0" itself and identifiers with a
// non-digit, such as "0a", are fine.
func hasLeadingZero(id string) bool {
	if len(id) < 2 || id[0] != '0' {
		return false
	}
	for _, c := range id {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// RangeFloor returns the lowest release an npm semver range can resolve to,
// such as "1.2.3" for "^1.2.3", "1.2.0" for "~1.2", "1.0.0" for "1.x" or
// ">=1.0.0 <2". For alternatives joined by "||" it returns the lowest floor,
// but only when every alternative has one.
//
// It reports false when the range states no lower bound ("*", "<2.0.0"), when
// it is not a semver range at all (dist-tags, URLs, paths, git specs, aliases,
// "workspace:" and "catalog:" protocols), when it involves a prerelease, whose
// floor depends on prerelease ordering a caller would have to reproduce, and
// when it cannot be satisfied.
func RangeFloor(spec string) (string, bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return "", false
	}

	var lowest *semverTuple
	for _, alt := range strings.Split(spec, "||") {
		floor, ok := alternativeFloor(alt)
		if !ok {
			return "", false
		}
		if lowest == nil || floor.less(*lowest) {
			f := floor
			lowest = &f
		}
	}
	return lowest.String(), true
}

// semverTuple is a release version without prerelease or build metadata.
type semverTuple [3]uint64

func (v semverTuple) less(o semverTuple) bool {
	for i := range v {
		if v[i] != o[i] {
			return v[i] < o[i]
		}
	}
	return false
}

func (v semverTuple) String() string {
	return strconv.FormatUint(v[0], 10) + "." + strconv.FormatUint(v[1], 10) + "." + strconv.FormatUint(v[2], 10)
}

// partialVersion is a version as written in a range: up to three numeric parts,
// where a missing part or an "x", "X" or "*" is a wildcard.
type partialVersion struct {
	parts semverTuple
	// fixed is the number of leading parts that are numbers, 0 to 3.
	fixed int
}

// floor is the lowest release the partial version matches.
func (p partialVersion) floor() semverTuple {
	return p.parts
}

// next is the lowest release above every version the partial version matches:
// 1.2.3 → 1.2.4, 1.2 → 1.3.0, 1 → 2.0.0. ok is false for a wildcard ("*",
// "x"), which matches every version and so has nothing above it.
func (p partialVersion) next() (semverTuple, bool) {
	if p.fixed == 0 {
		return semverTuple{}, false
	}
	return p.bump(p.fixed - 1), true
}

// bump increments part i and zeroes the parts after it.
func (p partialVersion) bump(i int) semverTuple {
	v := p.parts
	v[i]++
	for j := i + 1; j < len(v); j++ {
		v[j] = 0
	}
	return v
}

// caretCeiling is the exclusive upper bound of a caret range: the first
// non-zero part may not change, so ^1.2.3 → 2.0.0, ^0.2.3 → 0.3.0,
// ^0.0.3 → 0.0.4 and ^0.x → 1.0.0. ok is false for a wildcard, as for next.
func (p partialVersion) caretCeiling() (semverTuple, bool) {
	for i := 0; i < p.fixed; i++ {
		if p.parts[i] != 0 {
			return p.bump(i), true
		}
	}
	return p.next()
}

// tildeCeiling is the exclusive upper bound of a tilde range: ~1.2.3 → 1.3.0,
// ~1.2 → 1.3.0 and ~1 → 2.0.0. ok is false for a wildcard, as for next.
func (p partialVersion) tildeCeiling() (semverTuple, bool) {
	if p.fixed >= 2 {
		return p.bump(1), true
	}
	return p.next()
}

// alternativeFloor returns the floor of one "||" alternative: a hyphen range or
// a set of comparators that all have to hold.
func alternativeFloor(alt string) (semverTuple, bool) {
	// operatorSpace (specifier.go) joins an operator to its version: ">= 1.0.0".
	fields := strings.Fields(operatorSpace.ReplaceAllString(alt, "$1"))
	if len(fields) == 0 {
		return semverTuple{}, false
	}

	// hyphen range: "1.2.3 - 2.3.4"; its floor is the lower end
	if len(fields) == 3 && fields[1] == "-" {
		lo, ok := parsePartial(fields[0])
		if !ok || lo.fixed == 0 {
			return semverTuple{}, false
		}
		hi, ok := parsePartial(fields[2])
		if !ok {
			return semverTuple{}, false
		}
		if ceiling, ok := hi.next(); ok && !lo.floor().less(ceiling) {
			return semverTuple{}, false
		}
		return lo.floor(), true
	}

	var (
		floor    semverTuple
		hasFloor bool
		ceiling  semverTuple // exclusive upper bound
		hasCeil  bool
	)
	// raise and lower ignore a bound that is not there (ok false), so a
	// wildcard never becomes a floor or a ceiling.
	raise := func(v semverTuple, ok bool) {
		if !ok {
			return
		}
		if !hasFloor || floor.less(v) {
			floor, hasFloor = v, true
		}
	}
	lower := func(v semverTuple, ok bool) {
		if !ok {
			return
		}
		if !hasCeil || v.less(ceiling) {
			ceiling, hasCeil = v, true
		}
	}

	for _, f := range fields {
		op, ver := splitOperator(f)
		p, ok := parsePartial(ver)
		if !ok {
			return semverTuple{}, false
		}
		if p.fixed == 0 {
			// "*", "x", ">=*": no bound; "<*" or ">*" matches nothing
			if op == "<" || op == ">" {
				return semverTuple{}, false
			}
			continue
		}
		switch op {
		case "", "=", ">=", "^", "~", "~>":
			raise(p.floor(), true)
		case ">":
			raise(p.next())
		}
		switch op {
		case "", "=", "<=":
			lower(p.next())
		case "^":
			lower(p.caretCeiling())
		case "~", "~>":
			lower(p.tildeCeiling())
		case "<":
			lower(p.floor(), true)
		}
	}

	if !hasFloor {
		return semverTuple{}, false
	}
	if hasCeil && !floor.less(ceiling) {
		return semverTuple{}, false
	}
	return floor, true
}

// splitOperator splits a comparator into its operator and version.
func splitOperator(c string) (string, string) {
	for _, op := range []string{"<=", ">=", "~>", "<", ">", "=", "~", "^"} {
		if strings.HasPrefix(c, op) {
			return op, c[len(op):]
		}
	}
	return "", c
}

// parsePartial parses a version as written in a range: "1.2.3", "v1.2",
// "1.x", "*". Build metadata is ignored. A prerelease, a leading zero, more
// than three parts or anything that is not a number or wildcard is rejected.
func parsePartial(s string) (partialVersion, bool) {
	s = strings.TrimPrefix(s, "=")
	s = strings.TrimPrefix(s, "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	if s == "" || strings.Contains(s, "-") {
		return partialVersion{}, false
	}

	parts := strings.Split(s, ".")
	if len(parts) > 3 {
		return partialVersion{}, false
	}

	var p partialVersion
	wildcard := false
	for i, part := range parts {
		switch {
		case part == "x" || part == "X" || part == "*":
			wildcard = true
		case part == "" || (len(part) > 1 && part[0] == '0'):
			return partialVersion{}, false
		default:
			n, err := strconv.ParseUint(part, 10, 64)
			if err != nil {
				return partialVersion{}, false
			}
			// a number after a wildcard ("1.x.3") is ignored, as npm does
			if !wildcard {
				p.parts[i] = n
				p.fixed = i + 1
			}
		}
	}
	return p, true
}
