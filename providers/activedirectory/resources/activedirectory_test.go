// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"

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
