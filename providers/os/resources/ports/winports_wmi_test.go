// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ports

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/wmiquery"
)

func TestWinConnectionsFromRows(t *testing.T) {
	// Synthetic: the connections of testdata/windows_connections.json as CIM
	// rows, in the integer widths COM uses; no target showed these rows. They
	// must read as the PowerShell output does.
	f, err := os.Open("testdata/windows_connections.json")
	require.NoError(t, err)
	defer f.Close()
	want, err := ParseWindowsNetConnections(f)
	require.NoError(t, err)

	got, err := winConnectionsFromRows([]wmiquery.Row{
		{"LocalAddress": "0.0.0.0", "LocalPort": int32(22), "RemoteAddress": "0.0.0.0", "RemotePort": int32(0), "State": uint8(2), "OwningProcess": int32(3016)},
		{"LocalAddress": "127.0.0.1", "LocalPort": int32(47123), "RemoteAddress": "0.0.0.0", "RemotePort": int32(0), "State": uint8(100), "OwningProcess": int32(3496)},
	}, []wmiquery.Row{
		{"LocalAddress": "::", "LocalPort": int32(61627), "OwningProcess": int32(1400)},
		{"LocalAddress": "0.0.0.0", "LocalPort": int32(123), "OwningProcess": int32(1092)},
	})
	require.NoError(t, err)
	assert.Equal(t, want, got)

	// Synthetic: a NULL port; no target showed this.
	_, err = winConnectionsFromRows(nil, []wmiquery.Row{{"LocalAddress": "::", "LocalPort": nil, "OwningProcess": int32(4)}})
	assert.ErrorContains(t, err, "LocalPort")
}
