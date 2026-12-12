// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync/atomic"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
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

// Synthetic: a container image (an in-memory filesystem with no /proc and no
// /sys) has no network. v13 read interfaces and neighbors as null and routes
// as an error; none of them is a failure of the scan.
func TestNetworkWithoutRunningSystem(t *testing.T) {
	pf := &inventory.Platform{Name: "alpine", Family: []string{"linux", "unix", "os"}}
	newNetwork := func(t *testing.T) *mqlNetwork {
		return &mqlNetwork{MqlRuntime: memFSRuntimeOn(t, afero.NewMemMapFs(), pf)}
	}

	t.Run("v13 behavior keeps interfaces and neighbors null", func(t *testing.T) {
		withStructuredErrors(t, false)
		n := newNetwork(t)

		res, err := n.interfaces()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.True(t, n.Interfaces.IsNull())

		res, err = n.neighbors()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.True(t, n.Neighbors.IsNull())
	})

	t.Run("structured errors", func(t *testing.T) {
		withStructuredErrors(t, true)
		n := newNetwork(t)

		_, err := n.interfaces()
		assert.ErrorIs(t, err, llx.ErrNotApplicable)
		_, err = n.neighbors()
		assert.ErrorIs(t, err, llx.ErrNotApplicable)
	})

	t.Run("routes are not applicable", func(t *testing.T) {
		withStructuredErrors(t, false)
		_, err := newNetwork(t).routes()
		assert.ErrorIs(t, err, llx.ErrNotApplicable)
	})
}
