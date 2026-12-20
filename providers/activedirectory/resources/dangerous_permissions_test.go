// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "testing"

func TestRightTypeLabel(t *testing.T) {
	tests := []struct {
		name string
		ace  aceEntry
		want string
	}{
		// Measured: Samba 4.22.11 AD DC (cep test bed), 2026-12-20, ACEs on
		// AdminSDHolder. Full control (Domain Admins, SYSTEM) is stored as
		// 0x000F01FF and read as WriteOwner before the fix; GenericWrite
		// granted to Domain Users is stored as 0x00020028 and was not listed.
		{"full control as stored", aceEntry{aceType: 0x00, mask: 0x000F01FF}, "GenericAll"},
		{"GenericWrite as stored", aceEntry{aceType: 0x00, mask: 0x00020028}, "GenericWrite"},
		// Synthetic: single rights and the generic bits; no target showed
		// these alone.
		{"WriteDACL", aceEntry{aceType: 0x00, mask: rightWriteDACL}, "WriteDACL"},
		{"WriteOwner", aceEntry{aceType: 0x00, mask: rightWriteOwner}, "WriteOwner"},
		{"GenericAll bit", aceEntry{aceType: 0x00, mask: rightGenericAll}, "GenericAll"},
		{"DCSync right", aceEntry{aceType: 0x05, mask: rightDSControlAccess, objectGUID: guidDSReplicationGetChangesAll}, "DS-Replication-Get-Changes-All"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := rightTypeLabel(tt.ace); got != tt.want {
				t.Errorf("rightTypeLabel(%+v) = %q, want %q", tt.ace, got, tt.want)
			}
		})
	}
}
