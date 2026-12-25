// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/activedirectory/connection"
)

func TestChannelBindingRequired(t *testing.T) {
	keyMissing := fmt.Errorf("opening subkey %q: %w", `SYSTEM\CurrentControlSet\Services\NTDS\Parameters`, connection.ErrRegistryKeyNotFound)
	valueMissing := fmt.Errorf("reading registry value %q: %w", "LdapEnforceChannelBinding", connection.ErrRegistryValueNotFound)
	transport := errors.New("opening winreg pipe: connection reset")

	tests := []struct {
		name         string
		val          uint32
		err          error
		wantRequired bool
		wantKnown    bool
		wantErr      bool
	}{
		// Measured: Samba 4.22.11 AD DC (cep test bed), 2026-12-20: the
		// NTDS\Parameters key does not exist (BaseRegOpenKey answers
		// ERROR_FILE_NOT_FOUND), which read as an error before the fix.
		{"key missing", 0, keyMissing, false, false, false},
		// Synthetic: the documented LdapEnforceChannelBinding values and a
		// missing value on a Windows DC; no target showed these.
		{"value missing", 0, valueMissing, false, true, false},
		{"never", 0, nil, false, true, false},
		{"when supported", 1, nil, false, true, false},
		{"always", 2, nil, true, true, false},
		// Synthetic: a transport failure stays an error.
		{"transport error", 0, transport, false, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			required, known, err := channelBindingRequired(tt.val, tt.err)
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if required != tt.wantRequired || known != tt.wantKnown {
				t.Errorf("got required=%v known=%v, want required=%v known=%v", required, known, tt.wantRequired, tt.wantKnown)
			}
		})
	}
}

// Synthetic: refused and failed searches; no domain controller showed them.
func TestLapsAndRecycleBinUnreadable(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	denied := ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied"))
	hidden := ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no such object"))

	readers := map[string]func(error, *plugin.TValue[bool]) (bool, error){
		"laps": func(err error, f *plugin.TValue[bool]) (bool, error) { return lapsEnabledResult(nil, err, f) },
		"recycle bin": func(err error, f *plugin.TValue[bool]) (bool, error) {
			return recycleBinEnabledResult(nil, err, f)
		},
	}
	for name, read := range readers {
		t.Run(name, func(t *testing.T) {
			plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
			for _, refusal := range []error{denied, hidden} {
				var field plugin.TValue[bool]
				_, err := read(refusal, &field)
				require.NoError(t, err)
				assert.True(t, field.IsNull(), "a refused read is null, not false")
			}
			_, err := read(ldap.NewError(ldap.ErrorNetwork, errors.New("connection closed")), &plugin.TValue[bool]{})
			assert.Error(t, err)

			plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
			_, err = read(denied, &plugin.TValue[bool]{})
			assert.ErrorIs(t, err, llx.ErrForbidden)
			_, err = read(hidden, &plugin.TValue[bool]{})
			assert.ErrorIs(t, err, llx.ErrNotFound)
		})
	}
}

// Synthetic: entries as the schema and the Partitions container return them.
func TestLapsAndRecycleBinState(t *testing.T) {
	var field plugin.TValue[bool]
	enabled, err := lapsEnabledResult([]*ldap.Entry{ldap.NewEntry("CN=ms-Mcs-AdmPwd,CN=Schema", nil)}, nil, &field)
	require.NoError(t, err)
	assert.True(t, enabled)
	enabled, err = lapsEnabledResult(nil, nil, &field)
	require.NoError(t, err)
	assert.False(t, enabled)

	feature := "CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration,DC=example,DC=com"
	on := ldap.NewEntry("CN=Partitions", map[string][]string{"msDS-EnabledFeature": {feature}})
	enabled, err = recycleBinEnabledResult([]*ldap.Entry{on}, nil, &field)
	require.NoError(t, err)
	assert.True(t, enabled)
	enabled, err = recycleBinEnabledResult([]*ldap.Entry{ldap.NewEntry("CN=Partitions", nil)}, nil, &field)
	require.NoError(t, err)
	assert.False(t, enabled)
	assert.False(t, field.IsNull())

	_, err = recycleBinEnabledResult(nil, nil, &field)
	require.NoError(t, err)
	assert.True(t, field.IsNull(), "a container that was not returned says nothing")
}
