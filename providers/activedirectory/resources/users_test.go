// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "testing"

func TestKerberoastableData(t *testing.T) {
	enabled := int64(0x0200)  // NORMAL_ACCOUNT
	disabled := int64(0x0202) // NORMAL_ACCOUNT | ACCOUNTDISABLE
	spn := []string{"MSSQLSvc/sql01.cep.test:1433"}

	tests := []struct {
		name string
		uac  *int64
		spns []string
		sam  string
		want any
	}{
		// Synthetic: the decision table; no target showed these combinations
		// side by side.
		{"enabled with SPN", &enabled, spn, "svc-sql", true},
		{"disabled with SPN", &disabled, spn, "svc-sql", false},
		{"enabled without SPN", &enabled, nil, "svc-sql", false},
		{"krbtgt", &enabled, []string{"kadmin/changepw"}, "krbtgt", false},
		{"computer account", &enabled, spn, "SRV01$", false},
		// Synthetic: an unknown userAccountControl, which is what a plain
		// domain user reads on the Samba test bed (see TestUACFlagData); an
		// account with an SPN may or may not be enabled.
		{"unknown UAC with SPN", nil, spn, "svc-sql", nil},
		{"unknown UAC without SPN", nil, nil, "svc-sql", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := kerberoastableData(tt.uac, tt.spns, tt.sam).Value; got != tt.want {
				t.Errorf("kerberoastableData = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestExtractOU(t *testing.T) {
	for dn, want := range map[string]string{
		"CN=bob,OU=People,DC=x": "OU=People,DC=x",
		// Measured: a Samba 4.22.10 account whose name holds a comma, 2026-12-22.
		`CN=Ñandú\, Alice,OU=Sales\, EMEA,DC=x`: `OU=Sales\, EMEA,DC=x`,
		// Synthetic: an escaped backslash before the separator, and a DN with
		// one part.
		`CN=a\\,OU=b`: "OU=b",
		"DC=x":        "",
	} {
		if got := extractOU(dn); got != want {
			t.Errorf("extractOU(%q) = %q, want %q", dn, got, want)
		}
	}
}
