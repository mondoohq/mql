// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
)

const (
	UACAccountDisable             int64 = 0x0002
	UACLockout                    int64 = 0x0010
	UACPasswordNotRequired        int64 = 0x0020
	UACPasswordCantChange         int64 = 0x0040
	UACEncryptedTextPwdAllowed    int64 = 0x0080
	UACNormalAccount              int64 = 0x0200
	UACServerTrustAccount         int64 = 0x2000
	UACDontExpirePassword         int64 = 0x10000
	UACSmartcardRequired          int64 = 0x40000
	UACTrustedForDelegation       int64 = 0x80000
	UACNotDelegated               int64 = 0x100000
	UACUseDesKeyOnly              int64 = 0x200000
	UACDontRequirePreauth         int64 = 0x400000
	UACPasswordExpired            int64 = 0x800000
	UACTrustedToAuthForDelegation int64 = 0x1000000
	UACPartialSecretsAccount      int64 = 0x04000000
)

func uacHasFlag(uac int64, flag int64) bool {
	return (uac & flag) != 0
}

// parseUAC parses a userAccountControl value. It returns nil when the
// directory returned no value, which is what a scan account that may not
// read the attribute sees (for example once Pre-Windows 2000 Compatible
// Access is restricted), and when the value is not a number. Every account
// has a userAccountControl, so nil means unknown, never "no flags".
func parseUAC(raw string) *int64 {
	raw = strings.TrimSpace(strings.TrimRight(raw, "\x00"))
	if raw == "" {
		return nil
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return nil
	}
	return &v
}

// uacFlagData reports whether flag is set in uac, or null when uac is unknown.
func uacFlagData(uac *int64, flag int64) *llx.RawData {
	if uac == nil {
		return llx.NilData
	}
	return llx.BoolData(uacHasFlag(*uac, flag))
}

// uacEnabledData reports whether the account is enabled (ACCOUNTDISABLE not
// set), or null when uac is unknown.
func uacEnabledData(uac *int64) *llx.RawData {
	if uac == nil {
		return llx.NilData
	}
	return llx.BoolData(!uacHasFlag(*uac, UACAccountDisable))
}
