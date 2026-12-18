// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func findPoweradm(props []PoweradmProperty, name string) *PoweradmProperty {
	for i := range props {
		if props[i].Name == name {
			return &props[i]
		}
	}
	return nil
}

func TestParsePoweradmList(t *testing.T) {
	// Measured: Solaris 11.4.97.233.1 x86, OCI, 2026-12-15, with
	// system/kernel/power installed, settings as shipped. `poweradm list`
	// unprivileged.
	props, err := ParsePoweradmList(readFixture(t, "poweradm-list.txt"))
	require.NoError(t, err)
	assert.Len(t, props, 5)

	auth := findPoweradm(props, "active_control/administrative-authority")
	require.NotNil(t, auth)
	assert.Equal(t, "platform", *auth.Current)
	assert.Equal(t, "platform", *auth.Smf)
	assert.Nil(t, auth.Platform, "poweradm prints no platform value for it")

	susp := findPoweradm(props, "suspend/suspend-enable")
	require.NotNil(t, susp)
	assert.Equal(t, "false", *susp.Current)
	assert.Equal(t, "false", *susp.Smf)

	pd := findPoweradm(props, "platform-disabled")
	require.NotNil(t, pd)
	assert.Equal(t, "false", *pd.Current)
	assert.Nil(t, pd.Smf)
	assert.Nil(t, pd.Platform)
}

func TestParsePoweradmListSmfAuthority(t *testing.T) {
	// Measured: the same host after `poweradm set administrative-authority=smf`,
	// `poweradm set time-to-full-capacity=100` and `poweradm set
	// suspend-enable=true`: the current value follows SMF, not the platform.
	props, err := ParsePoweradmList(readFixture(t, "poweradm-list-smf.txt"))
	require.NoError(t, err)

	ttfc := findPoweradm(props, "active_config/time-to-full-capacity")
	require.NotNil(t, ttfc)
	assert.Equal(t, "100", *ttfc.Current)
	assert.Equal(t, "250", *ttfc.Platform)
	assert.Equal(t, "100", *ttfc.Smf)

	susp := findPoweradm(props, "suspend/suspend-enable")
	require.NotNil(t, susp)
	assert.Equal(t, "true", *susp.Current)
}

func TestParsePoweradmListMalformed(t *testing.T) {
	// Synthetic: a name without values, and an item without "=".
	_, err := ParsePoweradmList("suspend/suspend-enable\n")
	assert.Error(t, err)
	_, err = ParsePoweradmList("suspend/suspend-enable current=false, smf\n")
	assert.Error(t, err)
}
