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
