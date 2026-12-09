// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package eos

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: written from the EOS MACsec configuration reference; no target
// showed this layout. Two profiles, one with every directive the parser
// reads and one with only a cipher, plus the `key source` and
// `key retirement` lines that share the `key` prefix with the CKN lines, a
// `no sci` line that must not read as `sci`, and interface bindings
// including one negated binding.
const macsecConfig = `hostname sw1
!
interface Ethernet1
   description uplink
   mac security profile CORE
!
interface Ethernet2
   mac security profile CORE
!
interface Ethernet3
   mac security profile LEGACY
!
interface Ethernet4
   no mac security profile
!
mac security
   license lic1 0123abcd
   fips restrictions
   profile CORE
      cipher aes256-gcm-xpn
      key 1a2b 7 070C285F4D0C1A0A1C fallback
      key 3c4d 7 104D000A0618 
      key retirement immediate
      key source shared-secret profile mka-keys
      mka key-server priority 10
      mka session rekey-period 3600
      sci
      traffic unprotected drop
   profile LEGACY
      cipher aes128-gcm
      no sci
!
management security
   ssl profile EAPI
      tls versions 1.2
!
`

func TestParseMacsecConfig(t *testing.T) {
	got := ParseMacsecConfig(macsecConfig)
	assert.True(t, got.FipsRestrictions)
	require.Len(t, got.Profiles, 2)

	prio, rekey := int64(10), int64(3600)
	assert.Equal(t, MacsecProfile{
		Name:               "CORE",
		Cipher:             "aes256-gcm-xpn",
		KeyNames:           []string{"1a2b", "3c4d"},
		FallbackKeyName:    "1a2b",
		KeySource:          "shared-secret profile mka-keys",
		KeyServerPriority:  &prio,
		RekeyPeriod:        &rekey,
		IncludeSci:         true,
		TrafficUnprotected: "drop",
	}, got.Profiles[0])

	// Unset values stay unset: no invented MKA defaults, and `no sci` is not
	// `sci`.
	legacy := got.Profiles[1]
	assert.Equal(t, "LEGACY", legacy.Name)
	assert.Equal(t, "aes128-gcm", legacy.Cipher)
	assert.Empty(t, legacy.KeyNames)
	assert.NotNil(t, legacy.KeyNames)
	assert.Empty(t, legacy.FallbackKeyName)
	assert.Nil(t, legacy.KeyServerPriority)
	assert.Nil(t, legacy.RekeyPeriod)
	assert.False(t, legacy.IncludeSci)
	assert.Empty(t, legacy.TrafficUnprotected)
}

// Synthetic: the CAK of a `key` line must not end up in any parsed field.
func TestParseMacsecConfig_NoKeyMaterial(t *testing.T) {
	got := ParseMacsecConfig(macsecConfig)
	for _, p := range got.Profiles {
		for _, v := range append(append([]string{}, p.KeyNames...), p.FallbackKeyName, p.KeySource) {
			assert.NotContains(t, v, "070C285F4D0C1A0A1C")
			assert.NotContains(t, v, "104D000A0618")
		}
	}
}

// Synthetic: an unparseable priority reads as unset, not as zero.
func TestParseMacsecConfig_BadPriority(t *testing.T) {
	got := ParseMacsecConfig("mac security\n   profile P\n      mka key-server priority high\n")
	require.Len(t, got.Profiles, 1)
	assert.Nil(t, got.Profiles[0].KeyServerPriority)
}

// Measured: vEOS 4.24.1.1F `show running-config all` (testdata/config), which
// carries no `mac security` section.
func TestParseMacsecConfig_NoneConfigured(t *testing.T) {
	raw, err := os.ReadFile("testdata/config")
	require.NoError(t, err)
	got := ParseMacsecConfig(string(raw))
	assert.False(t, got.FipsRestrictions)
	assert.Empty(t, got.Profiles)
	assert.NotNil(t, got.Profiles)
	assert.Empty(t, MacsecInterfaceBindings(string(raw)))
}

func TestMacsecInterfaceBindings(t *testing.T) {
	got := MacsecInterfaceBindings(macsecConfig)
	assert.Equal(t, map[string][]string{
		"CORE":   {"Ethernet1", "Ethernet2"},
		"LEGACY": {"Ethernet3"},
	}, got)
}
