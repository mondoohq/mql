// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSxadmStatus(t *testing.T) {
	// Measured: Solaris 11.4.86 x86, OCI E5.Flex, 2026-12-10. `sxadm status
	// -p -o extension,status,configuration,flags`, identical as opc and root.
	exts, err := ParseSxadmStatus(readFixture(t, "sxadm-status-p.txt"))
	require.NoError(t, err)
	require.Len(t, exts, 33)
	byName := map[string]SecurityExtension{}
	for _, e := range exts {
		byName[e.Name] = e
	}

	aslr := byName["aslr"]
	assert.Equal(t, "enabled.tagged-files", aslr.Status)
	assert.Equal(t, "enabled", aslr.State)
	require.NotNil(t, aslr.Model)
	assert.Equal(t, "tagged-files", *aslr.Model)
	require.NotNil(t, aslr.Configuration)
	assert.Equal(t, "default.default", *aslr.Configuration)
	assert.Equal(t, "default", *aslr.ConfiguredState)
	assert.Equal(t, "default", *aslr.ConfiguredModel)
	assert.Equal(t, SxadmFlags{Userland: true, Configurable: true}, aslr.Flags)

	nxstack := byName["nxstack"]
	assert.Equal(t, "enabled.all", nxstack.Status)
	assert.Equal(t, "all", *nxstack.Model)

	ibpb := byName["ibpb"]
	assert.Equal(t, "enabled", ibpb.State)
	assert.Nil(t, ibpb.Model, "a kernel extension has no model")
	assert.Equal(t, "default", *ibpb.Configuration)
	assert.Nil(t, ibpb.ConfiguredModel)
	assert.Equal(t, SxadmFlags{Kernel: true, Configurable: true, RebootRequired: true}, ibpb.Flags)

	btc := byName["btc_no"]
	assert.Equal(t, "enabled", btc.State)
	assert.Equal(t, "not supported", *btc.Configuration, "a read-only extension cannot be configured")
	assert.Equal(t, "not supported", *btc.ConfiguredState)
	assert.Equal(t, SxadmFlags{}, btc.Flags, "an empty flags field")

	fb := byName["fb_clear"]
	assert.Equal(t, "not supported", fb.Status)
	assert.Equal(t, "not supported", fb.State)
	assert.Nil(t, fb.Model)
}

func TestParseSxadmStatusConfigured(t *testing.T) {
	// Measured: Solaris 11.4.86 x86, OCI E5.Flex, 2026-12-10. The first two
	// lines after `sxadm enable -c model=all aslr; sxadm disable nxheap`,
	// the last two right after `sxadm delcust aslr; sxadm delcust nxheap`,
	// before the change applied.
	exts, err := ParseSxadmStatus(`aslr:enabled.all:enabled.all:u.c
nxheap:disabled:disabled:u.c
aslr:enabled.all:default:u.c
nxheap:disabled:default:u.c.p
`)
	require.NoError(t, err)
	require.Len(t, exts, 4)
	assert.Equal(t, "enabled", *exts[0].ConfiguredState)
	assert.Equal(t, "all", *exts[0].ConfiguredModel)
	assert.Equal(t, "disabled", exts[1].State)
	assert.Nil(t, exts[1].Model)
	assert.Equal(t, "disabled", *exts[1].ConfiguredState)
	assert.Nil(t, exts[1].ConfiguredModel)
	assert.Equal(t, "default", *exts[2].Configuration)
	assert.Nil(t, exts[2].ConfiguredModel, "a bare default on a userland extension")
	assert.False(t, exts[2].Flags.Pending)
	assert.Equal(t, SxadmFlags{Userland: true, Configurable: true, Pending: true}, exts[3].Flags)
}

func TestParseSxadmStatusUnknownFlag(t *testing.T) {
	// Synthetic: a flag letter sxadm(8) does not document; no target showed this.
	exts, err := ParseSxadmStatus("x:enabled:default:k.z\n")
	require.NoError(t, err)
	assert.Equal(t, SxadmFlags{Kernel: true}, exts[0].Flags)
}

func TestParseSxadmStatusEmpty(t *testing.T) {
	// Synthetic: no output; no target showed this.
	exts, err := ParseSxadmStatus("\n")
	require.NoError(t, err)
	assert.Empty(t, exts)
}

func TestParseSxadmStatusMalformed(t *testing.T) {
	// Synthetic: output that is not the requested -p format; no target showed this.
	for _, out := range []string{
		"EXTENSION  STATUS  FLAGS\n",
		// Measured: Solaris 11.4.86 x86, 2026-12-10, the three fields of
		// plain `sxadm status -p` (extension:status:flags).
		"aslr:enabled.tagged-files:u.c\n",
		":enabled.all:default.default:u.c\n",
		"aslr::default.default:u.c\n",
	} {
		_, err := ParseSxadmStatus(out)
		assert.Error(t, err, out)
	}
}

func TestSplitSxadmValue(t *testing.T) {
	// Measured: Solaris 11.4.86 x86, OCI, 2026-12-10; values from
	// `sxadm status -p`.
	cases := []struct {
		in, state, model string
	}{
		{"enabled.all", "enabled", "all"},
		{"enabled.tagged-files", "enabled", "tagged-files"},
		{"default.default", "default", "default"},
		{"default", "default", ""},
		{"disabled", "disabled", ""},
		{"not supported", "not supported", ""},
	}
	for _, c := range cases {
		s, m := SplitSxadmValue(c.in)
		require.NotNil(t, s, c.in)
		assert.Equal(t, c.state, *s, c.in)
		if c.model == "" {
			assert.Nil(t, m, c.in)
		} else {
			require.NotNil(t, m, c.in)
			assert.Equal(t, c.model, *m, c.in)
		}
	}
	s, m := SplitSxadmValue("")
	assert.Nil(t, s)
	assert.Nil(t, m)
}
