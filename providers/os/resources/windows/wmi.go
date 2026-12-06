// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
)

// psWMIError writes the error a WMI or CIM call threw to stderr, inside a
// catch block that has set $what to what was being read:
//
//	HRESULT 0x80041003: could not read Win32_Tpm: Access denied
//
// The message is translated on a localized host, the HRESULT is not, so the
// HRESULT is what WMIHResult reads. Get-WmiObject throws a
// ManagementException that carries it in ErrorCode, Get-CimInstance a
// CimException whose error id names it, and anything else (a DCOM
// UnauthorizedAccessException) carries it in HResult.
const psWMIError = `$x=$_.Exception;$h=$x.HResult;if($x.ErrorCode){$h=[int]$x.ErrorCode}elseif($_.FullyQualifiedErrorId -match 'HRESULT 0x(\w{8})'){$h=[Convert]::ToInt32($Matches[1],16)};[Console]::Error.WriteLine(('HRESULT 0x{0:X8}: {1}: {2}' -f $h,$what,$x.Message))`

const (
	// hresultWBEMAccessDenied is WBEM_E_ACCESS_DENIED.
	hresultWBEMAccessDenied = 0x80041003
	// hresultAccessDenied is E_ACCESSDENIED, a DCOM refusal.
	hresultAccessDenied = 0x80070005
	// hresultWBEMInvalidNamespace is WBEM_E_INVALID_NAMESPACE: the feature
	// that registers the namespace is not installed.
	hresultWBEMInvalidNamespace = 0x8004100E
)

// WMIHResult returns the HRESULT psWMIError wrote into msg, and false when
// msg carries none.
func WMIHResult(msg string) (uint32, bool) {
	_, rest, ok := strings.Cut(msg, "HRESULT 0x")
	if !ok || len(rest) < 8 {
		return 0, false
	}
	h, err := strconv.ParseUint(rest[:8], 16, 32)
	if err != nil {
		return 0, false
	}
	return uint32(h), true
}

// ClassifyWMIError marks err as forbidden when the HRESULT psWMIError wrote
// into it is an access denied. Any other failure is returned unchanged.
func ClassifyWMIError(err error) error {
	if err == nil {
		return nil
	}
	switch h, _ := WMIHResult(err.Error()); h {
	case hresultWBEMAccessDenied, hresultAccessDenied:
		return llx.Forbidden(err)
	}
	return err
}
