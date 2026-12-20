// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://duo.com/docs/adminapi#retrieve-phones and
// #retrieve-hardware-tokens. Phones and tokens name their users, tokens
// their administrators too.
func TestDevicesReverseReferences(t *testing.T) {
	runtime, _ := newTestRuntime(t, nil)
	root := testRoot(t, runtime)

	phones := root.GetPhones()
	require.NoError(t, phones.Error)
	unactivated := byField(t, phones.Data, func(p *mqlDuoPhone) string { return p.Id.Data }, "DPPHONE2XXXXXXXXXXXX")
	assert.False(t, unactivated.Activated.Data)
	assert.True(t, unactivated.LastSeenAt.IsNull())
	// An empty health value reads null, not false.
	assert.True(t, unactivated.Encrypted.IsNull())
	assert.True(t, unactivated.Tampered.IsNull())
	assert.True(t, unactivated.ScreenLockEnabled.IsNull())
	assert.True(t, unactivated.BiometricUnlockEnabled.IsNull())
	assert.True(t, unactivated.Quarantined.IsNull())
	users := unactivated.GetUsers()
	require.NoError(t, users.Error)
	assert.Empty(t, users.Data)

	tokens := root.GetHardwareTokens()
	require.NoError(t, tokens.Error)
	yk := byField(t, tokens.Data, func(tk *mqlDuoHardwareToken) string { return tk.Id.Data }, "DHTOKEN1XXXXXXXXXXXX")
	assert.True(t, yk.TotpStep.IsNull())
	admins := yk.GetAdmins()
	require.NoError(t, admins.Error)
	require.Len(t, admins.Data, 1)
	assert.Equal(t, "Ada Owner", admins.Data[0].(*mqlDuoAdmin).Name.Data)
}

// Synthetic: from https://duo.com/docs/adminapi#retrieve-phones (encrypted,
// fingerprint, screenlock and tampered take a yes word, a no word or
// Unknown).
func TestTriState(t *testing.T) {
	yes, no := true, false
	tests := []struct {
		v, yes, no string
		want       *bool
	}{
		{"Encrypted", "Encrypted", "Unencrypted", &yes},
		{"Unencrypted", "Encrypted", "Unencrypted", &no},
		{"Configured", "Configured", "Disabled", &yes},
		{"Disabled", "Configured", "Disabled", &no},
		{"Locked", "Locked", "Unlocked", &yes},
		{"Unlocked", "Locked", "Unlocked", &no},
		{"Tampered", "Tampered", "Not tampered", &yes},
		{"Not tampered", "Tampered", "Not tampered", &no},
		{"not Tampered", "Tampered", "Not tampered", &no},
		{"Unknown", "Tampered", "Not tampered", nil},
		{"", "Encrypted", "Unencrypted", nil},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, triState(tc.v, tc.yes, tc.no), tc.v)
	}
}
