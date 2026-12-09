// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: CloudEOS 4.34.2F reports `"vrfs": ["default"]` from `show
// management api http-commands`; the device's own list is returned without
// reading the running-config, which needs no runtime here.
func TestEapiVrfs_PrefersDeviceReportedList(t *testing.T) {
	e := &mqlAristaEosEapi{mqlAristaEosEapiInternal: mqlAristaEosEapiInternal{cacheVrfs: []string{"default"}}}
	got, err := e.vrfs()
	require.NoError(t, err)
	assert.Equal(t, []any{"default"}, got)
}

// Measured: CloudEOS 4.34.2F reports `"tlsProtocol": ["1.0", "1.1", "1.2",
// "1.3"]` and `"fipsEnabled": false` from `show management api http-commands`.
func TestEapiTlsVersionsAndFips_Reported(t *testing.T) {
	fips := false
	e := &mqlAristaEosEapi{mqlAristaEosEapiInternal: mqlAristaEosEapiInternal{
		cacheTlsProtocol: []string{"1.0", "1.1", "1.2", "1.3"},
		cacheFipsEnabled: &fips,
	}}
	got, err := e.tlsVersions()
	require.NoError(t, err)
	assert.Equal(t, []any{"1.0", "1.1", "1.2", "1.3"}, got)
	f, err := e.fipsEnabled()
	require.NoError(t, err)
	assert.False(t, f)
	assert.False(t, e.FipsEnabled.IsNull())
}

// Synthetic: a release whose response carries neither key reads null, not an
// empty version list or FIPS off; no target showed this.
func TestEapiTlsVersionsAndFips_AbsentIsNull(t *testing.T) {
	e := &mqlAristaEosEapi{}
	got, err := e.tlsVersions()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, e.TlsVersions.IsNull())
	_, err = e.fipsEnabled()
	require.NoError(t, err)
	assert.True(t, e.FipsEnabled.IsNull())
}
