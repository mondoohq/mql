// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package ports

import (
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Compares with sockets this test holds open, which cannot change between the
// reads the way the host's other connections do.
func TestNativeWindowsConnectionsFindOwnSockets(t *testing.T) {
	tcp4, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcp4.Close()
	tcp6, err := net.Listen("tcp6", "[::1]:0")
	require.NoError(t, err)
	defer tcp6.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer udp.Close()
	client, err := net.Dial("tcp4", tcp4.Addr().String())
	require.NoError(t, err)
	defer client.Close()

	conns, err := NativeWindowsConnections()
	require.NoError(t, err)

	pid := int64(os.Getpid())
	var got []string
	for _, c := range conns.TCP {
		if c.OwningProcess == pid && c.State != Bound {
			got = append(got, fmt.Sprintf("tcp %s:%d %d", c.LocalAddress, c.LocalPort, c.State))
		}
	}
	for _, e := range conns.UDP {
		if e.OwningProcess == pid {
			got = append(got, fmt.Sprintf("udp %s:%d", e.LocalAddress, e.LocalPort))
		}
	}
	assert.Subset(t, got, []string{
		fmt.Sprintf("tcp %s %d", tcp4.Addr(), Listen),
		fmt.Sprintf("tcp %s %d", tcp6.Addr(), Listen),
		fmt.Sprintf("tcp %s %d", client.LocalAddr(), Established),
		fmt.Sprintf("udp %s", udp.LocalAddr()),
	})
}
