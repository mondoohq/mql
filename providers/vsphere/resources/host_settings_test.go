// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestParseHostAdvancedSettingInt(t *testing.T) {
	t.Run("numeric value", func(t *testing.T) {
		n, err := parseHostAdvancedSettingInt("Security.AccountLockFailures", "5")
		require.NoError(t, err)
		assert.Equal(t, int64(5), n)
	})

	t.Run("empty value reads as zero", func(t *testing.T) {
		n, err := parseHostAdvancedSettingInt("UserVars.DcuiTimeOut", "")
		require.NoError(t, err)
		assert.Equal(t, int64(0), n)
	})

	t.Run("non-numeric value errors", func(t *testing.T) {
		_, err := parseHostAdvancedSettingInt("Mem.ShareForceSalting", "notanumber")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "Mem.ShareForceSalting")
	})
}

func TestParseHostBoolSetting(t *testing.T) {
	for value, want := range map[string]bool{"true": true, "1": true, "false": false, "0": false, "": false} {
		got, err := parseHostBoolSetting("Config.HostAgent.plugins.solo.enableMob", value)
		require.NoError(t, err)
		assert.Equal(t, want, got, value)
	}
}

// Measured: vcsim (govmomi 0.56, host 8.0.2 build 21997540), 2026-12-21. Its
// hosts report the single option Config.HostAgent.log.level. The second host is
// synthetic: it has the options set to the values that used to be made up.
func TestHostSettingsAreNullWhenTheHostDoesNotHaveThem(t *testing.T) {
	host := func(settings map[string]any) *mqlVsphereHost {
		return &mqlVsphereHost{AdvancedSettings: plugin.TValue[map[string]any]{Data: settings, State: plugin.StateIsSet}}
	}

	missing := host(map[string]any{"Config.HostAgent.log.level": "info"})
	assert.True(t, missing.GetAccountLockFailures().IsNull())
	assert.True(t, missing.GetEsxiShellTimeOut().IsNull())
	assert.True(t, missing.GetMobEnabled().IsNull())
	assert.True(t, missing.GetSyslogLogHost().IsNull())

	present := host(map[string]any{
		"Security.AccountLockFailures":            "0",
		"UserVars.ESXiShellTimeOut":               "600",
		"Config.HostAgent.plugins.solo.enableMob": "false",
		"Syslog.global.logHost":                   "",
	})
	lock := present.GetAccountLockFailures()
	assert.False(t, lock.IsNull())
	assert.Equal(t, int64(0), lock.Data)
	assert.Equal(t, int64(600), present.GetEsxiShellTimeOut().Data)
	assert.False(t, present.GetMobEnabled().IsNull())
	assert.False(t, present.GetSyslogLogHost().IsNull())
}
