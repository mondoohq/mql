// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/solarisadmin"
)

func TestSecurityExtensionArgs(t *testing.T) {
	// Measured: Solaris 11.4.86 x86, OCI E5.Flex, 2026-12-10, lines of
	// `sxadm status -p -o extension,status,configuration,flags`.
	exts, err := solarisadmin.ParseSxadmStatus(`nxstack:enabled.all:default.default:u.c
ibpb:enabled:default:k.c.r
btc_no:enabled:not supported:
fb_clear:not supported:not supported:
`)
	require.NoError(t, err)
	require.Len(t, exts, 4)

	a := securityExtensionArgs(exts[0])
	assert.Equal(t, "enabled.all", a["status"].Value)
	assert.Equal(t, true, a["enabled"].Value)
	assert.Equal(t, true, a["supported"].Value)
	assert.Equal(t, "all", a["model"].Value)
	assert.Equal(t, "default.default", a["configuration"].Value)
	assert.Nil(t, a["configuredEnabled"].Value, "the system default is neither enabled nor disabled")
	assert.Equal(t, "default", a["configuredModel"].Value)
	assert.Equal(t, true, a["userland"].Value)
	assert.Equal(t, false, a["kernel"].Value)
	assert.Equal(t, true, a["configurable"].Value)

	a = securityExtensionArgs(exts[1])
	assert.Nil(t, a["model"].Value)
	assert.Nil(t, a["configuredModel"].Value)
	assert.Equal(t, true, a["kernel"].Value)
	assert.Equal(t, true, a["rebootRequired"].Value)
	assert.Equal(t, false, a["pending"].Value)

	a = securityExtensionArgs(exts[2])
	assert.Equal(t, true, a["enabled"].Value)
	assert.Equal(t, "not supported", a["configuration"].Value)
	assert.Nil(t, a["configuredEnabled"].Value, "not supported is not a configuration")
	assert.Equal(t, false, a["configurable"].Value)

	a = securityExtensionArgs(exts[3])
	assert.Equal(t, false, a["enabled"].Value, "not supported is not enabled")
	assert.Equal(t, false, a["supported"].Value)
}

func TestSecurityExtensionArgsConfigured(t *testing.T) {
	// Measured: Solaris 11.4.86 x86, OCI E5.Flex, 2026-12-10. The first two
	// lines after `sxadm enable -c model=all aslr; sxadm disable nxheap`,
	// where mql read the same values; the last right after `sxadm delcust
	// nxheap`, before the change applied.
	exts, err := solarisadmin.ParseSxadmStatus(`aslr:enabled.all:enabled.all:u.c
nxheap:disabled:disabled:u.c
nxheap:disabled:default:u.c.p
`)
	require.NoError(t, err)
	a := securityExtensionArgs(exts[0])
	assert.Equal(t, true, a["enabled"].Value)
	assert.Equal(t, "all", a["model"].Value)
	assert.Equal(t, "enabled.all", a["configuration"].Value)
	assert.Equal(t, true, a["configuredEnabled"].Value)
	assert.Equal(t, "all", a["configuredModel"].Value)
	a = securityExtensionArgs(exts[1])
	assert.Equal(t, false, a["enabled"].Value)
	assert.Equal(t, true, a["supported"].Value)
	assert.Nil(t, a["model"].Value)
	assert.Equal(t, false, a["configuredEnabled"].Value)
	a = securityExtensionArgs(exts[2])
	assert.Nil(t, a["configuredEnabled"].Value, "default is neither enabled nor disabled")
	assert.Equal(t, true, a["pending"].Value)
}

func TestSecurityExtensionArgsUnknownState(t *testing.T) {
	// Synthetic: a state sxadm(8) does not document; no target showed this.
	a := securityExtensionArgs(solarisadmin.SecurityExtension{Name: "x", Status: "unknown", State: "unknown"})
	assert.Nil(t, a["enabled"].Value)
	assert.Nil(t, a["supported"].Value)
}
