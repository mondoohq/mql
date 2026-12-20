// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseRpcinfo(t *testing.T) {
	t.Run("rpcbind with statd", func(t *testing.T) {
		// Measured: Debian 13.8 container, rpcbind 1.2.7-1 and nfs-common rpc.statd, 2026-12-15.
		out := `   program vers proto   port  service
    100000    4   tcp    111  portmapper
    100000    3   tcp    111  portmapper
    100000    2   tcp    111  portmapper
    100000    4   udp    111  portmapper
    100000    3   udp    111  portmapper
    100000    2   udp    111  portmapper
    100024    1   udp  53699  status
    100024    1   tcp  50523  status
`
		got, err := parseRpcinfo(out)
		require.NoError(t, err)
		require.Len(t, got, 8)
		assert.Equal(t, rpcProgram{Program: 100000, Version: 4, Protocol: "tcp", Port: 111, Name: "portmapper"}, got[0])
		assert.Equal(t, rpcProgram{Program: 100024, Version: 1, Protocol: "udp", Port: 53699, Name: "status"}, got[6])
		assert.Equal(t, rpcProgram{Program: 100024, Version: 1, Protocol: "tcp", Port: 50523, Name: "status"}, got[7])
	})

	t.Run("program not named in /etc/rpc", func(t *testing.T) {
		// Measured: same Debian 13.8 container after deleting the status line from /etc/rpc, 2026-12-15.
		out := `   program vers proto   port  service
    100000    2   udp    111  portmapper
    100024    1   udp  53699
    100024    1   tcp  50523
`
		got, err := parseRpcinfo(out)
		require.NoError(t, err)
		require.Len(t, got, 3)
		assert.Equal(t, rpcProgram{Program: 100024, Version: 1, Protocol: "udp", Port: 53699, Name: ""}, got[1])
	})

	t.Run("header only", func(t *testing.T) {
		// Synthetic: a portmapper with no registrations at all; no target showed this.
		got, err := parseRpcinfo("   program vers proto   port  service\n")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("unexpected layout", func(t *testing.T) {
		// Synthetic: a line that is not a registration must fail, not be dropped.
		_, err := parseRpcinfo("   program vers proto   port  service\n    100000    4   tcp\n")
		assert.Error(t, err)
		_, err = parseRpcinfo("    100000    four   tcp    111  portmapper\n")
		assert.Error(t, err)
		_, err = parseRpcinfo("    100000    4   tcp    111  portmapper extra\n")
		assert.Error(t, err)
	})
}

func TestRpcPortmapperDown(t *testing.T) {
	// Measured: Debian 13.8 container with rpcbind installed but not started, 2026-12-15.
	assert.True(t, rpcPortmapperDown("rpcinfo: can't contact portmapper: RPC: Remote system error - No such file or directory\n"))
	// Synthetic: other failures are errors, not an empty registration list.
	assert.False(t, rpcPortmapperDown("sh: rpcinfo: command not found\n"))
	assert.False(t, rpcPortmapperDown(""))
}
