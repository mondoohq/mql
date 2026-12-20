// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "testing"

func TestUacHasFlag(t *testing.T) {
	tests := []struct {
		name string
		uac  int64
		flag int64
		want bool
	}{
		// Single flags
		{"disabled account", UACAccountDisable, UACAccountDisable, true},
		{"password never expires", UACDontExpirePassword, UACDontExpirePassword, true},
		{"preauth not required", UACDontRequirePreauth, UACDontRequirePreauth, true},
		{"normal account", UACNormalAccount, UACNormalAccount, true},

		// Flag not set
		{"disabled not set on normal", UACNormalAccount, UACAccountDisable, false},
		{"zero has no flags", 0, UACAccountDisable, false},
		{"zero has no preauth flag", 0, UACDontRequirePreauth, false},

		// Combined flags: 0x0202 = NormalAccount (0x0200) + AccountDisable (0x0002)
		{"combined: disabled detected", 0x0202, UACAccountDisable, true},
		{"combined: normal detected", 0x0202, UACNormalAccount, true},
		{"combined: preauth not present", 0x0202, UACDontRequirePreauth, false},

		// Real-world UAC values
		{"512 enabled normal account", 0x0200, UACNormalAccount, true},
		{"512 not disabled", 0x0200, UACAccountDisable, false},
		{"514 disabled normal account", 0x0202, UACAccountDisable, true},
		{"66048 password never expires", 0x10200, UACDontExpirePassword, true},
		{"66048 not disabled", 0x10200, UACAccountDisable, false},
		{"4260352 preauth not required", 0x410200, UACDontRequirePreauth, true},
		{"4260352 normal account", 0x410200, UACNormalAccount, true},

		// Delegation flags
		{"trusted for delegation", UACTrustedForDelegation, UACTrustedForDelegation, true},
		{"not delegated", UACNotDelegated, UACNotDelegated, true},
		{"trusted to auth for delegation", UACTrustedToAuthForDelegation, UACTrustedToAuthForDelegation, true},
		{"DES only", UACUseDesKeyOnly, UACUseDesKeyOnly, true},

		// Server trust (domain controllers)
		{"server trust", UACServerTrustAccount, UACServerTrustAccount, true},
		{"RODC partial secrets", UACPartialSecretsAccount, UACPartialSecretsAccount, true},

		// All security-relevant flags combined
		{"all flags: disabled", 0x05E703FF, UACAccountDisable, true},
		{"all flags: lockout", 0x05E703FF, UACLockout, true},
		{"all flags: reversible", 0x05E703FF, UACEncryptedTextPwdAllowed, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := uacHasFlag(tt.uac, tt.flag)
			if got != tt.want {
				t.Errorf("uacHasFlag(0x%X, 0x%X) = %v, want %v", tt.uac, tt.flag, got, tt.want)
			}
		})
	}
}

func TestParseUAC(t *testing.T) {
	// Measured: Samba 4.22.11 AD DC (cep test bed, pass state), 2026-12-20.
	// cep-scan (Read all properties) reads Guest as 66082; a plain domain
	// user, once Pre-Windows 2000 Compatible Access is restricted, gets no
	// userAccountControl at all.
	if got := parseUAC("66082"); got == nil || *got != 66082 {
		t.Errorf("parseUAC(\"66082\") = %v, want 66082", got)
	}
	if got := parseUAC(""); got != nil {
		t.Errorf("parseUAC(\"\") = %d, want nil (attribute not readable)", *got)
	}

	// Synthetic: trailing NUL, a non-number and an explicit 0; no target
	// showed these.
	if got := parseUAC("514\x00"); got == nil || *got != 514 {
		t.Errorf("parseUAC(\"514\\x00\") = %v, want 514", got)
	}
	if got := parseUAC("abc"); got != nil {
		t.Errorf("parseUAC(\"abc\") = %d, want nil", *got)
	}
	if got := parseUAC("0"); got == nil || *got != 0 {
		t.Errorf("parseUAC(\"0\") = %v, want 0, not nil", got)
	}
}

func TestUACFlagData(t *testing.T) {
	// Measured: Samba 4.22.11 AD DC (cep test bed, pass state), 2026-12-20:
	// Guest 66082 (ACCOUNTDISABLE | PASSWD_NOTREQD | NORMAL_ACCOUNT |
	// DONT_EXPIRE_PASSWORD), Administrator 1049088 (NORMAL_ACCOUNT |
	// NOT_DELEGATED).
	guest := int64(66082)
	admin := int64(1049088)

	if v := uacEnabledData(&guest).Value; v != false {
		t.Errorf("Guest enabled = %v, want false", v)
	}
	if v := uacFlagData(&guest, UACDontExpirePassword).Value; v != true {
		t.Errorf("Guest passwordNeverExpires = %v, want true", v)
	}
	if v := uacEnabledData(&admin).Value; v != true {
		t.Errorf("Administrator enabled = %v, want true", v)
	}
	if v := uacFlagData(&admin, UACNotDelegated).Value; v != true {
		t.Errorf("Administrator sensitiveAndCannotBeDelegated = %v, want true", v)
	}
	if v := uacFlagData(&admin, UACDontExpirePassword).Value; v != false {
		t.Errorf("Administrator passwordNeverExpires = %v, want false", v)
	}

	// Measured, same target: read by a plain domain user, every account's
	// userAccountControl is absent. Before the fix the account read as
	// enabled with no flags; it must be null.
	if v := uacEnabledData(nil).Value; v != nil {
		t.Errorf("enabled with unknown UAC = %v, want nil", v)
	}
	if v := uacFlagData(nil, UACDontExpirePassword).Value; v != nil {
		t.Errorf("flag with unknown UAC = %v, want nil", v)
	}
}
