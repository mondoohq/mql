// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://duo.com/docs/adminapi#retrieve-administrators,
// #administrative-units and #retrieve-webauthn-credentials.
func TestAdminsAndAdministrativeUnits(t *testing.T) {
	runtime, fake := newTestRuntime(t, nil)
	root := testRoot(t, runtime)

	admins := root.GetAdmins()
	require.NoError(t, admins.Error)
	require.Len(t, admins.Data, 2)

	owner := byField(t, admins.Data, func(a *mqlDuoAdmin) string { return a.Id.Data }, "DEADMIN1XXXXXXXXXXX")
	assert.Equal(t, "Owner", owner.Role.Data)
	assert.Equal(t, "owner", owner.RoleId.Data)
	assert.False(t, owner.RestrictedByAdminUnits.Data)
	token := owner.GetHardwareToken()
	require.NoError(t, token.Error)
	require.NotNil(t, token.Data)
	assert.Equal(t, "yk", token.Data.Type.Data)
	creds := owner.GetWebauthnCredentials()
	require.NoError(t, creds.Error)
	require.Len(t, creds.Data, 1)
	cred := creds.Data[0].(*mqlDuoWebauthnCredential)
	assert.Equal(t, "cross-platform", cred.RegisteredAs.Data)
	assert.Equal(t, []any{"usb", "nfc"}, cred.Transports.Data)
	credAdmin := cred.GetAdmin()
	require.NoError(t, credAdmin.Error)
	assert.Same(t, owner, credAdmin.Data)
	credUser := cred.GetUser()
	require.NoError(t, credUser.Error)
	assert.Nil(t, credUser.Data)
	assert.True(t, credUser.IsNull())

	helpdesk := byField(t, admins.Data, func(a *mqlDuoAdmin) string { return a.Id.Data }, "DEADMIN2XXXXXXXXXXX")
	assert.Equal(t, "Expired", helpdesk.Status.Data)
	assert.True(t, helpdesk.LastLoginAt.IsNull())
	assert.True(t, helpdesk.CreatedAt.IsNull())
	assert.True(t, helpdesk.Phone.IsNull())
	assert.True(t, helpdesk.PasswordChangeRequired.Data)
	noToken := helpdesk.GetHardwareToken()
	require.NoError(t, noToken.Error)
	assert.Nil(t, noToken.Data)
	assert.True(t, noToken.IsNull())

	units := helpdesk.GetAdministrativeUnits()
	require.NoError(t, units.Error)
	require.Len(t, units.Data, 1)
	unit := units.Data[0].(*mqlDuoAdministrativeUnit)
	assert.Equal(t, "EMEA", unit.Name.Data)
	assert.True(t, unit.RestrictByGroups.Data)

	unitAdmins := unit.GetAdmins()
	require.NoError(t, unitAdmins.Error)
	require.Len(t, unitAdmins.Data, 1)
	assert.Same(t, helpdesk, unitAdmins.Data[0])
	unitGroups := unit.GetGroups()
	require.NoError(t, unitGroups.Error)
	require.Len(t, unitGroups.Data, 1)
	assert.Equal(t, "Staff", unitGroups.Data[0].(*mqlDuoGroup).Name.Data)
	unitIntegrations := unit.GetIntegrations()
	require.NoError(t, unitIntegrations.Error)
	require.Len(t, unitIntegrations.Data, 1)
	assert.Equal(t, "Intranet", unitIntegrations.Data[0].(*mqlDuoIntegration).Name.Data)
	// The detail record is read once for the three fields.
	assert.Equal(t, 1, fake.count("/admin/v1/administrative_units/DHUNIT1XXXXXXXXXXXXX"))
}
