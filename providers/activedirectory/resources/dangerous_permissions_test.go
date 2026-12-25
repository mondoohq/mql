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
		// Measured: Samba 4.22.10 AD DC, 2026-12-22, (A;;CR;;;DU) on the domain
		// head, which lets Domain Users replicate password hashes.
		{"all extended rights, basic ACE", aceEntry{aceType: 0x00, mask: rightDSControlAccess}, "AllExtendedRights"},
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

// Measured: Samba 4.22.10 AD DC, 2026-12-22: one principal with two WriteDACL
// ACEs of different masks on Backup Operators read as the same finding twice.
func TestDangerousPermissionID(t *testing.T) {
	id := func(mask int64) string {
		p := &mqlActivedirectoryDangerousPermission{}
		p.TargetDN.Data = "CN=Backup Operators,CN=Builtin,DC=x"
		p.PrincipalSID.Data = "S-1-5-21-100-200-300-1114"
		p.RightType.Data = "WriteDACL"
		p.AccessMask.Data = mask
		res, err := p.id()
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if id(0x00040000) == id(0x00040010) {
		t.Error("two ACEs with different masks share an id")
	}
}
