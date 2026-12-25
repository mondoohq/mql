// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package gomod

import (
	"strconv"
	"strings"

	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/providers/os/resources/languages/golang"
)

// StdlibPackage and ToolchainPackage are the names the Go vulnerability
// database files advisories under for the standard library and for the build
// toolchain (cmd/go, cmd/link, ...). They are not the names Go uses for
// itself: Go's own name for the standard library is `std`, and a package
// reported under that name matches no advisory.
const (
	StdlibPackage    = "stdlib"
	ToolchainPackage = "toolchain"
)

// minGoMinor is the earliest Go 1.x minor version a runtime package is
// reported for. Before Go 1.21 the `go` directive is a language-compatibility
// marker and no `toolchain` directive exists, so a version read from it says
// nothing about which standard library a build links.
const minGoMinor = 21

// runtimeVersion returns the Go version the module's standard library and
// toolchain are attributed to, in the bare dotted form advisory ranges are
// stated in (`1.26.4`: no `go` prefix, no `v` prefix).
//
// The `toolchain` directive wins over the `go` directive, because it pins the
// toolchain while `go` only states the minimum: a module declaring `go 1.23.5`
// and `toolchain go1.23.6` is built with 1.23.6. `toolchain default` names no
// version, so the `go` directive decides.
//
// exact reports which of the two the version came from: true for a `toolchain`
// pin, false for the `go` minimum. ok is false when neither directive states a
// usable version (absent, malformed, or older than Go 1.21); no runtime package
// is reported then.
func (m *goMod) runtimeVersion() (version string, exact bool, ok bool) {
	if v, ok := normalizeGoVersion(m.Toolchain); ok {
		return v, true, true
	}
	if v, ok := normalizeGoVersion(m.GoVersion); ok {
		return v, false, true
	}
	return "", false, false
}

// normalizeGoVersion turns a `go` or `toolchain` directive value into the bare
// dotted release version: `go1.26.4` and `1.26.4` become `1.26.4`, `1.26`
// stays `1.26`, and a pre-release such as `1.26rc1` or `1.26.0-rc.1` is cut
// back to the release it precedes (`1.26`, `1.26.0`), since advisory ranges
// are stated in releases. Anything else (`default`, an empty value, a version
// that is not 1.x or is older than Go 1.21) is rejected.
func normalizeGoVersion(s string) (string, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "go")
	if s == "" {
		return "", false
	}
	if i := strings.IndexAny(s, "-+"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "rc"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "beta"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSuffix(s, ".")

	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return "", false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major != 1 {
		return "", false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || minor < minGoMinor {
		return "", false
	}
	if len(parts) == 3 {
		if _, err := strconv.Atoi(parts[2]); err != nil {
			return "", false
		}
	}
	return s, true
}

// runtimePackages returns the Go standard library and toolchain as packages.
//
// No `require` line names them, yet every build links the first and runs the
// second, and the Go vulnerability database advises both as packages of their
// own. Both carry the same version. They are not the same kind of dependency:
// the standard library is code the program calls, the toolchain is code that
// runs during the build.
//
// No CPE is attached. The version is usually the module's declared minimum
// rather than the toolchain that built it, which is too weak a claim to match
// by product name alone.
func (m *goMod) runtimePackages() languages.Packages {
	version, _, ok := m.runtimeVersion()
	if !ok {
		return nil
	}
	pkgs := make(languages.Packages, 0, 2)
	for _, name := range []string{StdlibPackage, ToolchainPackage} {
		pkgs = append(pkgs, &languages.Package{
			Name:         name,
			Version:      version,
			Purl:         golang.NewPackageUrl(name, version),
			Direct:       languages.DirectFlag(true),
			EvidenceList: golang.NewEvidenceList(m.evidence),
		})
	}
	return pkgs
}
