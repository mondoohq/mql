// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	"go.mondoo.com/mql/providers/os/resources/windows"
	"go.mondoo.com/mql/utils/syncx"
)

func TestWindowsTpmAccessDeniedIsForbidden(t *testing.T) {
	// Measured: Windows Server 2016 en-US, 2026-12-05, a batch-logon standard
	// user; an administrator reads Win32_Tpm on the same host.
	conn, err := mock.New(0, &inventory.Asset{Platform: windowsPlatform}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			powershell.Encode(windows.PSGetTpm): {
				Stderr:     "HRESULT 0x80041003: could not read Win32_Tpm: Access denied\r\n",
				ExitStatus: 1,
			},
		},
	}))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
	raw, err := CreateResource(runtime, "windows.tpm", map[string]*llx.RawData{})
	require.NoError(t, err)

	_, err = raw.(*mqlWindowsTpm).load()
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
	assert.Contains(t, err.Error(), "Access denied")
}
