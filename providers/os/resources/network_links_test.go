// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Measured: interfaces of a Debian 13.8 host as a user other than root sees
// them in sysfs, 2026-12-31.
func TestNetworkInterfaceRelations(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	for path, content := range map[string]string{
		"/sys/class/net/bond0/uevent":        "DEVTYPE=bond\nINTERFACE=bond0\nIFINDEX=16\n",
		"/sys/class/net/p0/uevent":           "INTERFACE=p0\nIFINDEX=9\n",
		"/sys/class/net/p0/master/uevent":    "DEVTYPE=bond\nINTERFACE=bond0\nIFINDEX=16\n",
		"/sys/class/net/svlan/uevent":        "DEVTYPE=vlan\nINTERFACE=svlan\nIFINDEX=18\n",
		"/sys/class/net/svlan/lower_bond0/x": "",
	} {
		writeMemFSFile(t, mockFS, path, []byte(content))
	}
	runtime := memFSRuntimeOn(t, mockFS, &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}})
	res, err := CreateResource(runtime, "network", map[string]*llx.RawData{})
	require.NoError(t, err)

	ifaces := map[string]*mqlNetworkInterface{}
	list := []any{}
	for _, name := range []string{"bond0", "p0", "svlan"} {
		iface := &mqlNetworkInterface{MqlRuntime: runtime, Name: plugin.TValue[string]{Data: name, State: plugin.StateIsSet}}
		ifaces[name] = iface
		list = append(list, iface)
	}
	res.(*mqlNetwork).Interfaces = plugin.TValue[[]any]{Data: list, State: plugin.StateIsSet}

	assert.Equal(t, "bond", ifaces["bond0"].GetType().Data)
	assert.Equal(t, []any{ifaces["p0"]}, ifaces["bond0"].GetPorts().Data)
	assert.Same(t, ifaces["bond0"], ifaces["p0"].GetController().Data)
	assert.Same(t, ifaces["bond0"], ifaces["svlan"].GetParent().Data)

	// Not a VLAN is null, a VLAN whose id is refused is an error.
	assert.True(t, ifaces["p0"].GetVlanId().IsNull())
	assert.ErrorIs(t, ifaces["svlan"].GetVlanId().Error, llx.ErrForbidden)

	assert.True(t, ifaces["p0"].GetType().IsNull())
	assert.True(t, ifaces["p0"].GetParent().IsNull())
	assert.True(t, ifaces["bond0"].GetController().IsNull())
	assert.Empty(t, ifaces["p0"].GetPorts().Data)
	assert.False(t, ifaces["p0"].GetPorts().IsNull())
}
