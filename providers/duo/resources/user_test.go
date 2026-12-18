// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://duo.com/docs/adminapi#retrieve-users and
// #retrieve-groups. A user's groups, phones and tokens resolve against one
// read of each collection, and a group's members come from the user list.
func TestUsersAndReferences(t *testing.T) {
	runtime, fake := newTestRuntime(t, nil)
	root := testRoot(t, runtime)
	assert.Equal(t, root.ApiHostname.Data, root.__id)

	users := root.GetUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 2)

	jsmith := byField(t, users.Data, func(u *mqlDuoUser) string { return u.Username.Data }, "jsmith")
	assert.Equal(t, "active", jsmith.Status.Data)
	assert.True(t, jsmith.IsEnrolled.Data)
	assert.Equal(t, []any{"jsmith", "john.smith"}, jsmith.Aliases.Data)
	assert.Equal(t, "DDDIRXXXXXXXXXXXXXXX", jsmith.DirectoryKey.Data)
	assert.Equal(t, int64(1765000000), jsmith.LastLoginAt.Data.Unix())
	assert.True(t, jsmith.LockoutReason.IsNull())

	groups := jsmith.GetGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 1)
	assert.Equal(t, "Staff", groups.Data[0].(*mqlDuoGroup).Name.Data)

	phones := jsmith.GetPhones()
	require.NoError(t, phones.Error)
	require.Len(t, phones.Data, 1)
	phone := phones.Data[0].(*mqlDuoPhone)
	assert.True(t, phone.Encrypted.Data)
	assert.True(t, phone.ScreenLockEnabled.Data)
	assert.True(t, phone.BiometricUnlockEnabled.Data)
	assert.False(t, phone.Tampered.Data)
	assert.False(t, phone.Tampered.IsNull())
	assert.Equal(t, "2025-03-04T15:04:04Z", phone.LastSeenAt.Data.Format("2006-01-02T15:04:05Z07:00"))

	tokens := jsmith.GetHardwareTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 1)
	assert.Equal(t, "h6", tokens.Data[0].(*mqlDuoHardwareToken).Type.Data)

	creds := jsmith.GetWebauthnCredentials()
	require.NoError(t, creds.Error)
	require.Len(t, creds.Data, 1)
	assert.Equal(t, "WAUSER1XXXXXXXXXXXXX", creds.Data[0].(*mqlDuoWebauthnCredential).Key.Data)

	kiosk := byField(t, users.Data, func(u *mqlDuoUser) string { return u.Username.Data }, "kiosk")
	assert.Equal(t, "bypass", kiosk.Status.Data)
	assert.False(t, kiosk.IsEnrolled.Data)
	assert.Equal(t, "Not enrolled", kiosk.LockoutReason.Data)
	assert.True(t, kiosk.LastLoginAt.IsNull())
	assert.True(t, kiosk.RealName.IsNull())
	assert.Equal(t, []any{}, kiosk.Aliases.Data)
	kioskPhones := kiosk.GetPhones()
	require.NoError(t, kioskPhones.Error)
	assert.Empty(t, kioskPhones.Data)

	// The reverse edge: the Kiosks group's members.
	allGroups := root.GetGroups()
	require.NoError(t, allGroups.Error)
	kiosks := byField(t, allGroups.Data, func(g *mqlDuoGroup) string { return g.Name.Data }, "Kiosks")
	assert.Equal(t, "Bypass", kiosks.Status.Data)
	members := kiosks.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 1)
	assert.Same(t, kiosk, members.Data[0])

	// The group resolved through the user is the same resource as the one
	// in the group list.
	staff := byField(t, allGroups.Data, func(g *mqlDuoGroup) string { return g.Name.Data }, "Staff")
	assert.Same(t, staff, groups.Data[0])

	assert.Equal(t, 1, fake.count("/admin/v1/users"))
	assert.Equal(t, 1, fake.count("/admin/v1/groups"))
	assert.Equal(t, 1, fake.count("/admin/v1/phones"))
}
