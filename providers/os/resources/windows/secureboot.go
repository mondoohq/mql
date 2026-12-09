// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// PSConfirmSecureBoot reports Secure Boot state.
//
// Confirm-SecureBootUEFI throws a PlatformNotSupportedException ("Cmdlet not
// supported on this platform: 0xC0000002") on a legacy BIOS host, which yields
// efi=false, enabled=false and setupMode=false. For a caller without
// administrator rights it throws an UnauthorizedAccessException ("Unable to set
// proper privileges"), on UEFI and BIOS hosts alike, before it reads anything.
// The script then reports Refused and takes the firmware type from the
// firmware_type environment variable, which any user can read ("UEFI" or
// "Legacy"). A legacy BIOS host cannot boot with Secure Boot, so its state is
// still known; on UEFI only efi is. Any other exception is reported as Error.
// The exception type decides, never its message, which Windows localizes.
const PSConfirmSecureBoot = `
$out = [ordered]@{ Efi = $null; Enabled = $null; SetupMode = $null; Refused = $false; Error = $null }
try {
    $out.Enabled = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
    $out.Efi = $true
    try {
        $sm = Get-SecureBootUEFI -Name SetupMode -ErrorAction Stop
        if ($sm -and $sm.Bytes.Length -ge 1) { $out.SetupMode = ($sm.Bytes[0] -eq 1) }
    } catch {
        if ($_.Exception -is [System.UnauthorizedAccessException]) { $out.Refused = $true }
    }
} catch {
    $ex = $_.Exception
    if ($ex -is [System.PlatformNotSupportedException]) {
        $out.Efi = $false; $out.Enabled = $false; $out.SetupMode = $false
    } elseif ($ex -is [System.UnauthorizedAccessException]) {
        $out.Refused = $true
        switch ($env:firmware_type) {
            'UEFI'   { $out.Efi = $true }
            'Legacy' { $out.Efi = $false; $out.Enabled = $false; $out.SetupMode = $false }
        }
    } else {
        $out.Error = $ex.GetType().FullName + ': ' + $ex.Message
    }
}
[PSCustomObject]$out | ConvertTo-Json
`

// SecureBootStatus is the parsed result of PSConfirmSecureBoot. A nil value
// is one the script could not read.
type SecureBootStatus struct {
	Efi       *bool `json:"Efi"`
	Enabled   *bool `json:"Enabled"`
	SetupMode *bool `json:"SetupMode"`
	// Refused is set when the firmware variables could not be read because
	// the caller lacks administrator rights.
	Refused bool `json:"Refused"`
	// Error is the exception Confirm-SecureBootUEFI threw, when it is neither
	// a refusal nor the legacy BIOS case.
	Error string `json:"Error"`
}

// ParseSecureBoot decodes the JSON emitted by PSConfirmSecureBoot.
func ParseSecureBoot(r io.Reader) (*SecureBootStatus, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}

	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, errors.New("no output from the Secure Boot query")
	}

	var status SecureBootStatus
	if err := json.Unmarshal(data, &status); err != nil {
		return nil, err
	}
	return &status, nil
}

// PSSecureBootKeys reads the Secure Boot key databases PK, KEK, db and dbx,
// each as the base64 of its EFI_SIGNATURE_LIST data. Get-SecureBootUEFI
// throws an UnauthorizedAccessException for a caller without administrator
// rights and a PlatformNotSupportedException on a legacy BIOS host. A
// variable the firmware does not hold, as PK is in setup mode, fails with
// STATUS_VARIABLE_NOT_FOUND (0xC0000100), which the message carries as a
// code that Windows does not localize; that variable is reported Absent.
// Any other exception is reported as Error.
const PSSecureBootKeys = `
$out = [ordered]@{ Refused = $false; NotEfi = $false; Error = $null; Variables = [ordered]@{} }
foreach ($name in 'PK','KEK','db','dbx') {
    try {
        $v = Get-SecureBootUEFI -Name $name -ErrorAction Stop
        $b = $null
        if ($v -and $v.Bytes) { $b = [Convert]::ToBase64String($v.Bytes) }
        $out.Variables[$name] = [ordered]@{ Bytes = $b; Absent = ($b -eq $null) }
    } catch {
        $ex = $_.Exception
        if ($ex -is [System.UnauthorizedAccessException]) { $out.Refused = $true; break }
        if ($ex -is [System.PlatformNotSupportedException]) { $out.NotEfi = $true; break }
        if ($ex.Message -match '0xC0000100') {
            $out.Variables[$name] = [ordered]@{ Bytes = $null; Absent = $true }
            continue
        }
        $out.Error = $name + ': ' + $ex.GetType().FullName + ': ' + $ex.Message
        break
    }
}
[PSCustomObject]$out | ConvertTo-Json -Depth 4
`

// SecureBootVariable is one key database read by PSSecureBootKeys.
type SecureBootVariable struct {
	// Bytes is the base64 of the variable's EFI_SIGNATURE_LIST data.
	Bytes string `json:"Bytes"`
	// Absent is set when the firmware does not hold the variable.
	Absent bool `json:"Absent"`
}

// SecureBootKeys is the parsed result of PSSecureBootKeys.
type SecureBootKeys struct {
	// Refused is set when the caller lacks administrator rights.
	Refused bool `json:"Refused"`
	// NotEfi is set on a legacy BIOS host.
	NotEfi bool `json:"NotEfi"`
	// Error is the exception that stopped the script, when it is neither
	// of the above nor an absent variable.
	Error string `json:"Error"`
	// Variables holds PK, KEK, db and dbx by name.
	Variables map[string]SecureBootVariable `json:"Variables"`
}

// ParseSecureBootKeys decodes the JSON emitted by PSSecureBootKeys.
func ParseSecureBootKeys(r io.Reader) (*SecureBootKeys, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, errors.New("no output from the Secure Boot key query")
	}
	var keys SecureBootKeys
	if err := json.Unmarshal(data, &keys); err != nil {
		return nil, err
	}
	return &keys, nil
}
