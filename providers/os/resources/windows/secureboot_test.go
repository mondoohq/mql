// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSecureBoot(t *testing.T) {
	t.Run("UEFI host with Secure Boot enabled", func(t *testing.T) {
		input := `{ "Efi": true, "Enabled": true, "SetupMode": false }`
		status, err := ParseSecureBoot(strings.NewReader(input))
		require.NoError(t, err)
		assert.Equal(t, new(true), status.Efi)
		assert.Equal(t, new(true), status.Enabled)
		assert.Equal(t, new(false), status.SetupMode)
		assert.False(t, status.Refused)
	})

	// Synthetic: Get-SecureBootUEFI failed for a reason other than a refusal;
	// no target showed this.
	t.Run("setup mode not read", func(t *testing.T) {
		input := `{ "Efi": true, "Enabled": true, "SetupMode": null, "Refused": false, "Error": null }`
		status, err := ParseSecureBoot(strings.NewReader(input))
		require.NoError(t, err)
		assert.Nil(t, status.SetupMode)
	})

	// Synthetic: Confirm-SecureBootUEFI threw an exception that is neither a
	// refusal nor the legacy BIOS case; no target showed this.
	t.Run("other exception", func(t *testing.T) {
		input := `{ "Efi": null, "Enabled": null, "SetupMode": null, "Refused": false, "Error": "System.InvalidOperationException: boom" }`
		status, err := ParseSecureBoot(strings.NewReader(input))
		require.NoError(t, err)
		assert.Equal(t, "System.InvalidOperationException: boom", status.Error)
		assert.Nil(t, status.Efi)
	})

	// Synthetic: the script always prints JSON, so no output means nothing was
	// read. It must not read as a legacy BIOS host.
	t.Run("empty output is an error", func(t *testing.T) {
		_, err := ParseSecureBoot(strings.NewReader("  \n"))
		require.Error(t, err)
	})
}

// Measured: Windows 10 Pro 22H2 (19045) in de-DE, Azure Trusted Launch with
// Secure Boot on, PSConfirmSecureBoot run as a standard (non-admin) user,
// 2026-12-06. Windows 10 en-US and Windows Server 2025 fr-FR printed the same
// bytes. Confirm-SecureBootUEFI throws UnauthorizedAccessException ("Es
// konnten keine ordnungsgemäßen Berechtigungen festgelegt werden. Zugriff
// verweigert." on the German host). The firmware type is still readable, so
// efi is true; enabled and setupMode were not read and must stay nil, not
// false.
func TestParseSecureBootRefusedOnUefi(t *testing.T) {
	f, err := os.Open("./testdata/secureboot_refused_uefi.json")
	require.NoError(t, err)
	defer f.Close()

	status, err := ParseSecureBoot(f)
	require.NoError(t, err)

	assert.True(t, status.Refused)
	assert.Equal(t, new(true), status.Efi)
	assert.Nil(t, status.Enabled)
	assert.Nil(t, status.SetupMode)
}

// Measured: Windows Server 2019 (17763) on legacy BIOS, PSConfirmSecureBoot
// run as a standard user, 2026-12-06. Confirm-SecureBootUEFI refuses before it
// checks the platform, so a standard user sees UnauthorizedAccessException on
// BIOS too. firmware_type reads "Legacy", and a BIOS host cannot boot with
// Secure Boot, so all three values are known.
func TestParseSecureBootRefusedOnLegacyBios(t *testing.T) {
	f, err := os.Open("./testdata/secureboot_refused_legacy_bios.json")
	require.NoError(t, err)
	defer f.Close()

	status, err := ParseSecureBoot(f)
	require.NoError(t, err)

	assert.True(t, status.Refused)
	assert.Equal(t, new(false), status.Efi)
	assert.Equal(t, new(false), status.Enabled)
	assert.Equal(t, new(false), status.SetupMode)
}

// A real reading from a legacy-BIOS host, captured through the shipped
// PSConfirmSecureBoot script on Windows Server 2016, 2019 and 2022, all of
// which produced identical output. Confirm-SecureBootUEFI fails there with
// "Cmdlet not supported on this platform: 0xC0000002", which the script has to
// turn into efi=false rather than into an error.
func TestParseSecureBootLegacyBios(t *testing.T) {
	f, err := os.Open("./testdata/secureboot_legacy_bios.json")
	require.NoError(t, err)
	defer f.Close()

	status, err := ParseSecureBoot(f)
	require.NoError(t, err)

	assert.Equal(t, new(false), status.Efi)
	assert.Equal(t, new(false), status.Enabled)
	assert.Equal(t, new(false), status.SetupMode)
	assert.False(t, status.Refused)
}

// A real reading from a UEFI host: Windows Server 2025 (10.0.26100), where
// Confirm-SecureBootUEFI succeeds and returns False. This is the case the
// legacy-BIOS fixture cannot cover, because there efi and enabled are both
// false for the same reason. Here they have to be told apart: the firmware is
// UEFI, Secure Boot is off, and the platform is in setup mode, which means the
// platform key can be replaced without authentication.
func TestParseSecureBootUefiInSetupMode(t *testing.T) {
	f, err := os.Open("./testdata/secureboot_uefi_setupmode.json")
	require.NoError(t, err)
	defer f.Close()

	status, err := ParseSecureBoot(f)
	require.NoError(t, err)

	assert.Equal(t, new(true), status.Efi)
	assert.Equal(t, new(false), status.Enabled)
	assert.Equal(t, new(true), status.SetupMode)
}

// Synthetic: no Windows host was measured. The shape is what
// PSSecureBootKeys writes with ConvertTo-Json.
func TestParseSecureBootKeys(t *testing.T) {
	keys, err := ParseSecureBootKeys(strings.NewReader(`{
  "Refused": false,
  "NotEfi": false,
  "Error": null,
  "Variables": {
    "PK": { "Bytes": "oVnApeSUp0qHtasVXCvwcg==", "Absent": false },
    "KEK": { "Bytes": null, "Absent": true }
  }
}`))
	require.NoError(t, err)
	assert.False(t, keys.Refused)
	assert.Empty(t, keys.Error)
	assert.Equal(t, "oVnApeSUp0qHtasVXCvwcg==", keys.Variables["PK"].Bytes)
	assert.True(t, keys.Variables["KEK"].Absent)

	keys, err = ParseSecureBootKeys(strings.NewReader(`{"Refused": true, "NotEfi": false, "Error": null, "Variables": {}}`))
	require.NoError(t, err)
	assert.True(t, keys.Refused)

	_, err = ParseSecureBootKeys(strings.NewReader("  "))
	assert.Error(t, err)
}
