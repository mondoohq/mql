// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"encoding/xml"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestAccountArgs(t *testing.T) {
	// Synthetic: every field of the documented account record.
	var a accountRecord
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "12", "username": "jdoe", "realname": "Jane Doe", "email": "jdoe@example.com",
		"ldapServerId": 3, "distinguishedName": "cn=jdoe", "siteId": 4,
		"accessLevel": "SiteAccess", "privilegeLevel": "AUDITOR",
		"lastPasswordChange": "2026-07-21T17:32:28Z", "changePasswordOnNextLogin": true,
		"failedLoginAttempts": 2, "accountStatus": "Disabled", "accountType": "FEDERATED"}`), &a))
	args := accountArgs(a)
	for field, want := range map[string]any{
		"id": "12", "name": "jdoe", "fullName": "Jane Doe", "email": "jdoe@example.com",
		"enabled": false, "accountType": "FEDERATED", "accessLevel": "SiteAccess",
		"privilegeLevel": "AUDITOR", "directoryUser": true, "distinguishedName": "cn=jdoe",
		"passwordChangeRequired": true, "failedLoginAttemptCount": int64(2),
	} {
		assert.Equal(t, want, args[field].Value, field)
	}
	changed, ok := args["passwordLastChangedAt"].Value.(*time.Time)
	require.True(t, ok)
	assert.True(t, time.Date(2026, 7, 21, 17, 32, 28, 0, time.UTC).Equal(*changed))
	assert.Equal(t, jamfID("4"), a.SiteID)

	// Synthetic: absent values are null, not false, zero or year 1, and -1 is
	// no directory service.
	a = accountRecord{}
	require.NoError(t, json.Unmarshal([]byte(`{"id": "13", "ldapServerId": -1}`), &a))
	args = accountArgs(a)
	for _, field := range []string{"enabled", "passwordChangeRequired", "failedLoginAttemptCount", "passwordLastChangedAt"} {
		assert.Nil(t, args[field].Value, field)
	}
	assert.Equal(t, false, args["directoryUser"].Value)

	assert.True(t, *accountEnabled("Enabled"))
}

func TestApiTime(t *testing.T) {
	want := time.Date(2026, 7, 21, 17, 32, 28, 0, time.UTC)
	// Synthetic: the documented form, fractional seconds, and an offset
	// without a colon.
	for _, in := range []string{"2026-07-21T17:32:28Z", "2026-07-21T17:32:28.000Z", "2026-07-21T19:32:28+0200"} {
		got := apiTime(in)
		require.NotNil(t, got, in)
		assert.True(t, want.Equal(*got), in)
	}
	assert.Nil(t, apiTime(""))
	assert.Nil(t, apiTime("never"))
}

func TestAccountGroupRecord(t *testing.T) {
	// Synthetic: the documented account group record.
	var g accountGroupRecord
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "5", "name": "Admins", "accessLevel": "FullAccess", "privilegeLevel": "ADMINISTRATOR",
		"siteId": "-1", "ldapServerId": "2",
		"members": [{"id": "12", "username": null}], "privileges": ["Read Computers"]}`), &g))
	assert.Equal(t, jamfID("5"), g.ID)
	assert.Equal(t, "Admins", g.Name)
	assert.Equal(t, "FullAccess", g.AccessLevel)
	assert.Equal(t, "ADMINISTRATOR", g.PrivilegeLevel)
	assert.Equal(t, jamfID("-1"), g.SiteID)
	assert.Equal(t, jamfID("2"), g.LdapServerID)
	assert.Equal(t, []string{"Read Computers"}, g.Privileges)
	require.Len(t, g.Members, 1)
	assert.Equal(t, jamfID("12"), g.Members[0].ID)
}

func TestAccountPrivilegeNames(t *testing.T) {
	// Synthetic: privileges in several areas, one of them repeated.
	var detail accountPrivileges
	require.NoError(t, xml.Unmarshal([]byte(`<account><id>12</id><privileges>
		<jss_objects><privilege>Read Computers</privilege><privilege>Read Policies</privilege></jss_objects>
		<jss_settings/>
		<jss_actions><privilege>Read Computers</privilege><privilege>Flush MDM Commands</privilege></jss_actions>
	</privileges></account>`), &detail))
	assert.Equal(t, []string{"Read Computers", "Read Policies", "Flush MDM Commands"}, detail.names())

	assert.Equal(t, []string{}, accountPrivileges{}.names())
}

func TestAccountAdministrator(t *testing.T) {
	set := func(v string) plugin.TValue[string] {
		return plugin.TValue[string]{Data: v, State: plugin.StateIsSet}
	}
	account := func(access, level string, groupLevels ...string) *mqlJamfAccount {
		groups := []any{}
		for _, l := range groupLevels {
			groups = append(groups, &mqlJamfAccountGroup{PrivilegeLevel: set(l)})
		}
		return &mqlJamfAccount{
			AccessLevel:    set(access),
			PrivilegeLevel: set(level),
			Groups:         plugin.TValue[[]any]{Data: groups, State: plugin.StateIsSet},
		}
	}

	// Synthetic: the account's own set counts for full and site access, only
	// the groups' sets for group-based access.
	tests := []struct {
		name    string
		account *mqlJamfAccount
		want    bool
	}{
		{"full access administrator", account("FullAccess", "ADMINISTRATOR"), true},
		{"site administrator", account("SiteAccess", "ADMINISTRATOR"), true},
		{"custom account in an admin group", account("FullAccess", "CUSTOM", "ADMINISTRATOR"), false},
		{"group-based, admin group", account("GroupBasedAccess", "CUSTOM", "AUDITOR", "ADMINISTRATOR"), true},
		{"group-based, own level ignored", account("GroupBasedAccess", "ADMINISTRATOR", "AUDITOR"), false},
		{"group-based, no groups", account("GroupBasedAccess", "ADMINISTRATOR"), false},
	}
	for _, tt := range tests {
		got, err := tt.account.administrator()
		require.NoError(t, err, tt.name)
		assert.Equal(t, tt.want, got, tt.name)
	}
}
