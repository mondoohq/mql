// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestModuleVersion(t *testing.T) {
	// Measured: `go version -m` on /usr/local/bin/traefik of traefik:v3 and
	// traefik:v2.11, 2026-12-16.
	assert.Equal(t, "3.8.2", ModuleVersion("github.com/traefik/traefik/v3", "v3.8.2"))
	assert.Equal(t, "2.11.66", ModuleVersion("github.com/traefik/traefik/v2", "v2.11.66"))

	// Synthetic: a build from a checkout, and another program's binary.
	assert.Empty(t, ModuleVersion("github.com/traefik/traefik/v3", "(devel)"))
	assert.Empty(t, ModuleVersion("github.com/traefik/whoami", "v1.10.0"))
	assert.Empty(t, ModuleVersion("github.com/traefik/traefikee", "v2.0.0"))
}

func TestParseVersionOutput(t *testing.T) {
	// Measured: `traefik version` in traefik:v3, 2026-12-16.
	out := "Version:      3.8.2\nCodename:     salers\nGo version:   go1.27.5\nBuilt:        2026-12-10T17:47:24Z\nOS/Arch:      linux/arm64\n"
	assert.Equal(t, "3.8.2", ParseVersionOutput(out))

	// Synthetic: output without a version line.
	assert.Empty(t, ParseVersionOutput("traefik: command not found\n"))
}
