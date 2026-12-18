// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/duo/connection"
)

// Synthetic: settings values come as numbers, numeric strings, booleans or
// null; null stays null.
func TestSettings(t *testing.T) {
	runtime, _ := newTestRuntime(t, nil)
	root := testRoot(t, runtime)

	s := root.GetSettings()
	require.NoError(t, s.Error)
	settings := s.Data
	assert.Equal(t, int64(10), settings.LockoutThreshold.Data)
	assert.True(t, settings.LockoutExpireMinutes.IsNull())
	assert.Equal(t, int64(100), settings.UnenrolledUserLockoutThreshold.Data)
	assert.Equal(t, int64(30), settings.InactiveUserExpirationDays.Data)
	assert.Equal(t, "limit", settings.HelpdeskBypass.Data)
	assert.True(t, settings.UserManagersCanPutUsersInBypass.Data)
	assert.True(t, settings.PasswordRequiresNumeric.Data)
	assert.False(t, settings.PasswordRequiresSpecial.Data)
	assert.Equal(t, 20.0, settings.UserTelephonyCostMax.Data)

	m := root.GetAdminAllowedAuthMethods()
	require.NoError(t, m.Error)
	assert.True(t, m.Data.WebauthnEnabled.Data)
	assert.True(t, m.Data.SmsEnabled.Data)
	assert.True(t, m.Data.VerifiedPushLength.IsNull())
}

// Synthetic: an Admin API application without "Grant settings" gets 403
// 40301 from https://duo.com/docs/adminapi#retrieve-settings; the field
// fails with a refusal that names the grant instead of reading null.
func TestSettingsForbidden(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string][2]int{"/admin/v1/settings": {403, 40301}})
	root := testRoot(t, runtime)

	s := root.GetSettings()
	require.Error(t, s.Error)
	assert.ErrorIs(t, s.Error, llx.ErrForbidden)
	var classified *llx.Error
	require.ErrorAs(t, s.Error, &classified)
	assert.Equal(t, []string{connection.PermSettings}, classified.Permissions)
}
