// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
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

func newDriversResource(t *testing.T, stderr string, exit int) *mqlWindowsDrivers {
	t.Helper()
	conn, err := mock.New(0, &inventory.Asset{Platform: windowsPlatform}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			powershell.Encode(windows.DriversScript): {Stderr: stderr, ExitStatus: exit},
		},
	}))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
	raw, err := CreateResource(runtime, "windows.drivers", map[string]*llx.RawData{})
	require.NoError(t, err)
	return raw.(*mqlWindowsDrivers)
}

func TestWindowsDriversQueryFailure(t *testing.T) {
	// Measured: Windows Server 2016 en-US, 2026-12-05, a batch-logon standard
	// user; an administrator lists 310 drivers on the same host.
	stderr := "NotSpecified HRESULT 0x80041001,Microsoft.Management.Infrastructure.CimCmdlets.GetCimInstanceCommand: Generic failure \r\n"

	t.Run("before structured errors it reports no drivers, as v13 did", func(t *testing.T) {
		require.False(t, plugin.StructuredErrors())
		list, err := newDriversResource(t, stderr, windows.DriversQueryFailed).list()
		require.NoError(t, err)
		assert.Empty(t, list)
	})

	t.Run("with structured errors it returns the query error", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		_, err := newDriversResource(t, stderr, windows.DriversQueryFailed).list()
		require.ErrorContains(t, err, "Generic failure")
	})

	t.Run("any other script failure is an error in both modes", func(t *testing.T) {
		// Synthetic: PowerShell itself failed; no target showed this.
		require.False(t, plugin.StructuredErrors())
		_, err := newDriversResource(t, "powershell crashed", 1).list()
		require.ErrorContains(t, err, "powershell crashed")
	})
}
