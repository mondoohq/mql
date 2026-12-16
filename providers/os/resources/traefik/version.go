// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"regexp"
	"strings"
)

// ModuleVersion returns Traefik's version from the main module of a Go
// binary's build information, "" when the binary is not a Traefik release
// build. Releases are built from the github.com/traefik/traefik/vN module,
// tagged vX.Y.Z; a build from a checkout reports "(devel)".
func ModuleVersion(modulePath, version string) string {
	if modulePath != "github.com/traefik/traefik" && !strings.HasPrefix(modulePath, "github.com/traefik/traefik/v") {
		return ""
	}
	if version == "" || version == "(devel)" {
		return ""
	}
	return strings.TrimPrefix(version, "v")
}

var reVersionOutput = regexp.MustCompile(`(?m)^Version:\s+(\S+)`)

// ParseVersionOutput reads the version from the output of `traefik version`,
// "" when it has none.
func ParseVersionOutput(out string) string {
	m := reVersionOutput.FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	return m[1]
}
