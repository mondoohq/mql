// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseCoreadm(t *testing.T) {
	// Synthetic: the example output of coreadm(8), Oracle Solaris 11.4
	// Reference Manual; no target showed this.
	out := `    global core file pattern: /var/cores/core.%f.%p
kernel zone core file pattern: /var/cores/%z/kzcore.%t
    global core file content: all
      init core file pattern: core
      init core file content: default
           global core dumps: enabled
      kernel zone core dumps: enabled
      per-process core dumps: enabled
     global setid core dumps: enabled
per-process setid core dumps: disabled
    global core dump logging: disabled
            retention policy: summary
       diagnostic core dumps: enabled
`
	s := ParseCoreadm(out)
	assert.Len(t, s, 13)
	assert.Equal(t, "/var/cores/core.%f.%p", s["global core file pattern"])
	assert.Equal(t, "/var/cores/%z/kzcore.%t", s["kernel zone core file pattern"])
	assert.Equal(t, "all", s["global core file content"])
	assert.Equal(t, "core", s["init core file pattern"])
	assert.Equal(t, "enabled", s["global setid core dumps"])
	assert.Equal(t, "disabled", s["per-process setid core dumps"])
	assert.Equal(t, "disabled", s["global core dump logging"])
	assert.Equal(t, "summary", s["retention policy"])
}

func TestParseCoreadmUnsetPattern(t *testing.T) {
	// Synthetic: a system with no global core file pattern, where coreadm
	// prints the label with nothing after it; no target showed this.
	s := ParseCoreadm("    global core file pattern: \n           global core dumps: disabled\n")
	v, ok := s["global core file pattern"]
	assert.True(t, ok)
	assert.Equal(t, "", v)
	_, ok = s["kernel zone core file pattern"]
	assert.False(t, ok, "a label coreadm does not print is absent")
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
