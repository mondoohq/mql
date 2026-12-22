// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/vim25/types"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/vsphere/connection/vsimulator"
)

func TestVsphereResourceID(t *testing.T) {
	// api
	id := "//platformid.api.mondoo.app/runtime/vsphere/instance/ha-host"
	ok := IsVsphereResourceID(id)
	assert.False(t, ok)

	// esxi host
	id = "//platformid.api.mondoo.app/runtime/vsphere/instance/ha-host/moid/HostSystem-ha-host"
	ok = IsVsphereResourceID(id)
	assert.True(t, ok)

	// vm
	id = "//platformid.api.mondoo.app/runtime/vsphere/instance/ha-host/moid/VirtualMachine-4"
	ok = IsVsphereResourceID(id)
	assert.True(t, ok)
}

func TestVsphereID(t *testing.T) {
	id := "//platformid.api.mondoo.app/runtime/vsphere/instance/ha-host"
	ok := IsVsphereID(id)
	assert.True(t, ok)
}

func TestMrnParser(t *testing.T) {
	id := VsphereResourceID("uuid", types.ManagedObjectReference{Type: "VirtualMachine", Value: "4"}.Encode())
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/vsphere/instance/uuid/moid/VirtualMachine-4", id)
	ok := IsVsphereResourceID(id)
	assert.True(t, ok)

	moid, err := ParseVsphereResourceID(id)

	require.NoError(t, err)
	assert.Equal(t, "VirtualMachine", moid.Type)
	assert.Equal(t, "4", moid.Value)
}

func TestEsxiVersionWithoutEsxcli(t *testing.T) {
	// Measured: govmomi's vCenter simulator (the same as vmware/vcsim),
	// 2026-12-21. Its hosts refuse the esxcli call. Version and build are in its
	// host inventory (govmomi simulator/esx).
	vs, err := vsimulator.New()
	require.NoError(t, err)
	defer vs.Close()
	port, err := strconv.Atoi(vs.Server.URL.Port())
	require.NoError(t, err)
	conn, err := NewVsphereConnection(1, &inventory.Asset{}, &inventory.Config{
		Type:     "vsphere",
		Host:     vs.Server.URL.Hostname(),
		Port:     int32(port),
		Insecure: true,
		Credentials: []*vault.Credential{{
			Type:   vault.CredentialType_password,
			User:   vsimulator.Username,
			Secret: []byte(vsimulator.Password),
		}},
	})
	require.NoError(t, err)

	hosts, err := find.NewFinder(conn.Client().Client).HostSystemList(context.Background(), "/...")
	require.NoError(t, err)
	require.NotEmpty(t, hosts)
	_, err = esxiVersion(hosts[0])
	require.Error(t, err, "the simulator answers esxcli now, so this no longer tests the fallback")

	version, err := conn.EsxiVersion(hosts[0].Reference().Encode())
	require.NoError(t, err)
	assert.Equal(t, "8.0.2", version.Version)
	assert.Equal(t, "21997540", version.Build)

	// Synthetic: a host that the inventory does not know either.
	_, err = conn.EsxiVersion("HostSystem-host-does-not-exist")
	assert.Error(t, err)
}
