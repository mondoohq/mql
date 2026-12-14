// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func TestWMIHResult(t *testing.T) {
	// Measured: Windows Server 2016 en-US, 2026-12-05, standard user, the
	// line psWMIError wrote for Get-CimInstance Win32_Tpm.
	h, ok := WMIHResult("failed to retrieve TPM information: HRESULT 0x80041003: could not read Win32_Tpm: Access denied")
	assert.True(t, ok)
	assert.Equal(t, uint32(0x80041003), h)

	// Synthetic: no HRESULT, a short one, and one that is not hex.
	for _, msg := range []string{"Get-Tpm failed", "HRESULT 0x8004", "HRESULT 0xZZZZZZZZ: x"} {
		_, ok = WMIHResult(msg)
		assert.False(t, ok, msg)
	}
}

func TestClassifyWMIError(t *testing.T) {
	// Measured: Windows 10 ja-JP, 2026-12-05, standard user. WMI's access
	// denied on Win32_Tpm and Win32_EncryptableVolume, with the localized
	// message the HRESULT stands in for.
	err := ClassifyWMIError(errors.New("HRESULT 0x80041003: could not read Win32_Tpm: アクセスは拒否されました"))
	assert.True(t, errors.Is(err, llx.ErrForbidden))
	assert.Contains(t, err.Error(), "アクセスは拒否されました", "the target's own words survive")

	// Synthetic: a DCOM access denied; no target showed this.
	err = ClassifyWMIError(errors.New("HRESULT 0x80070005: could not read Win32_Tpm: Access is denied."))
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	// Measured: Windows Server 2016 en-US, 2026-12-05, standard user.
	// Win32_SystemDriver's generic failure does not say it is a refusal.
	err = ClassifyWMIError(errors.New("HRESULT 0x80041001: could not read Win32_SystemDriver: Generic failure"))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))

	// Measured: Windows Server 2016 en-US, 2026-12-05, the BitLocker
	// namespace is missing. Not installed is not a refusal.
	err = ClassifyWMIError(errors.New("HRESULT 0x8004100E: could not read Win32_EncryptableVolume: Invalid namespace"))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))

	assert.NoError(t, ClassifyWMIError(nil))
}
