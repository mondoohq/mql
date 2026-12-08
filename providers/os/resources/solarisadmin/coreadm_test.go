// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseCoreadm(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-07. `coreadm` as root; some
	// labels are indented with tabs, and the report has lines the man page
	// example lacks (core diagnostic alert, automated service request).
	s := ParseCoreadm(readFixture(t, "coreadm.txt"))
	assert.Len(t, s, 15)
	assert.Equal(t, "/var/cores/core.%z.%f.%u.%p", s["global core file pattern"])
	assert.Equal(t, "/var/cores/kzone.%z.%t", s["kernel zone core file pattern"])
	assert.Equal(t, "default", s["global core file content"])
	assert.Equal(t, "core", s["init core file pattern"])
	assert.Equal(t, "disabled", s["global core dumps"], "a tab-indented label")
	assert.Equal(t, "enabled", s["per-process core dumps"])
	assert.Equal(t, "disabled", s["global setid core dumps"])
	assert.Equal(t, "disabled", s["per-process setid core dumps"])
	assert.Equal(t, "disabled", s["global core dump logging"])
	assert.Equal(t, "summary", s["retention policy"])
	assert.Equal(t, "enabled", s["diagnostic core dumps"])
	assert.Equal(t, "enabled", s["automated service request"])
}

func TestParseCoreadmManPage(t *testing.T) {
	// Synthetic: the example of coreadm(8), Oracle Solaris 11.4 Reference
	// Manual, which sets every option the measured host leaves off.
	out := `    global core file pattern: /var/cores/core.%f.%p
    global core file content: all
           global core dumps: enabled
     global setid core dumps: enabled
per-process setid core dumps: disabled
    global core dump logging: disabled
`
	s := ParseCoreadm(out)
	assert.Equal(t, "all", s["global core file content"])
	assert.Equal(t, "enabled", s["global setid core dumps"])
	_, ok := s["kernel zone core file pattern"]
	assert.False(t, ok, "a label coreadm does not print is absent")
}

func TestParseCoreadmUnsetPattern(t *testing.T) {
	// Synthetic: no global core file pattern, the label with nothing after it.
	s := ParseCoreadm("    global core file pattern: \n")
	v, ok := s["global core file pattern"]
	assert.True(t, ok)
	assert.Equal(t, "", v)
}

func TestCoreadmEnabled(t *testing.T) {
	b, ok := CoreadmEnabled("enabled")
	assert.True(t, ok)
	assert.True(t, b)
	b, ok = CoreadmEnabled("disabled")
	assert.True(t, ok)
	assert.False(t, b)
	_, ok = CoreadmEnabled("")
	assert.False(t, ok)
}
