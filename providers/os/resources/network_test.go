// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/syncx"
)

func TestRouteDetailData(t *testing.T) {
	// Synthetic: a detail the route source did not report reads null, not
	// an empty string that no comparison matches.
	empty := routeDetailData("")
	assert.Nil(t, empty.Value)

	// Measured: the protocol of the default route on CentOS Stream 10.
	set := routeDetailData("dhcp")
	assert.Equal(t, types.String, set.Type)
	assert.Equal(t, "dhcp", set.Value)
}

type countingConnection struct {
	*mock.Connection
	command string
	runs    atomic.Int32
}

func (c *countingConnection) RunCommand(command string) (*shared.Command, error) {
	if command == c.command {
		c.runs.Add(1)
	}
	return c.Connection.RunCommand(command)
}

func TestNetworkDetectsInterfacesOnce(t *testing.T) {
	// Measured: the route table fixture is CentOS Stream 10. Interfaces and
	// routes both need the interfaces, which `ip addr show` detects.
	pf := &inventory.Platform{Name: "centos", Family: []string{"redhat", "linux", "unix", "os"}}
	mockConn, err := mock.New(0, &inventory.Asset{Platform: pf},
		mock.WithPath("./networkinterface/testdata/linux_routes_centos-stream10.toml"))
	require.NoError(t, err)
	conn := &countingConnection{Connection: mockConn, command: "ip addr show"}
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}, Callback: &providerCallbacks{}}

	n := &mqlNetwork{MqlRuntime: runtime}
	_, err = n.interfaces()
	require.NoError(t, err)
	_, err = n.routes()
	require.NoError(t, err)

	assert.Equal(t, int32(1), conn.runs.Load())
}
