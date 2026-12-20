// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseEepromX86(t *testing.T) {
	// Measured: Solaris 11.4.97.233.1 x86, OCI, 2026-12-15. On x86 eeprom
	// reads /boot/solaris/bootenv.rc. Captured after `eeprom
	// security-mode=command`, `eeprom mql-test=` and `eeprom
	// security-password=Sekr3tValue`, which x86 eeprom prints back in clear
	// text.
	out := readFixture(t, "eeprom-x86.txt")
	assert.Contains(t, out, "security-password=Sekr3tValue", "the fixture holds the secret")

	v := ParseEeprom(out)
	assert.Len(t, v, 13)
	assert.Equal(t, "command", v["security-mode"])
	assert.Equal(t, "ttya", v["console"])
	assert.Equal(t, "9600,8,n,1,-", v["ttya-mode"])
	e, ok := v["mql-test"]
	assert.True(t, ok)
	assert.Equal(t, "", e, "a variable set to nothing is present and empty")
	_, ok = v["security-password"]
	assert.False(t, ok, "security-password is never returned")
	for _, val := range v {
		assert.NotContains(t, val, "Sekr3tValue")
	}
}

func TestParseEepromNotAvailable(t *testing.T) {
	// Measured: the same host before security-mode was set, `eeprom security-mode`.
	v := ParseEeprom("security-mode: data not available.\n")
	assert.Empty(t, v)
}

func TestParseEepromSparc(t *testing.T) {
	// Synthetic: SPARC OpenBoot output in the shape of eeprom(8), with a
	// multi-line nvramrc and a value containing "="; no SPARC host was
	// available.
	out := `auto-boot?=true
security-mode=full
security-password=hunter2
second line of secret
nvramrc=devalias disk1 /pci@300/disk@0
." boot=disk1"
oem-banner: data not available.
boot-command=boot
`
	v := ParseEeprom(out)
	assert.Equal(t, "true", v["auto-boot?"])
	assert.Equal(t, "full", v["security-mode"])
	assert.Equal(t, "devalias disk1 /pci@300/disk@0\n.\" boot=disk1\"", v["nvramrc"])
	assert.Equal(t, "boot", v["boot-command"])
	_, ok := v["security-password"]
	assert.False(t, ok)
	for _, val := range v {
		assert.NotContains(t, val, "hunter2")
		assert.NotContains(t, val, "second line of secret", "continuation lines of the secret are dropped too")
	}
	_, ok = v["oem-banner"]
	assert.False(t, ok)
}
