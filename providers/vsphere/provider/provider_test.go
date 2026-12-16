// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vmware/govmomi/simulator"
	"github.com/vmware/govmomi/simulator/esx"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/vsphere/connection/vsimulator"
)

func newTestService() (*vsimulator.VsphereSimulator, *Service, *plugin.ConnectRes) {
	vs, err := vsimulator.New()
	if err != nil {
		panic(err)
	}
	srv := &Service{
		Service: plugin.NewService(),
	}
	resp, err := connectSimulator(vs, srv, &inventory.Config{})
	if err != nil {
		panic(err)
	}
	return vs, srv, resp
}

// connectSimulator connects to the simulator with the address and credentials
// added to conf.
func connectSimulator(vs *vsimulator.VsphereSimulator, srv *Service, conf *inventory.Config) (*plugin.ConnectRes, error) {
	port, err := strconv.Atoi(vs.Server.URL.Port())
	if err != nil {
		return nil, err
	}
	conf.Type = "vsphere"
	conf.Host = vs.Server.URL.Hostname()
	conf.Port = int32(port)
	conf.Insecure = true // allows self-signed certificates
	conf.Credentials = []*vault.Credential{{
		Type:   vault.CredentialType_password,
		User:   vsimulator.Username,
		Secret: []byte(vsimulator.Password),
	}}
	return srv.Connect(&plugin.ConnectReq{
		Asset: &inventory.Asset{Connections: []*inventory.Config{conf}},
	}, nil)
}

func TestResource_Vsphere(t *testing.T) {
	vs, srv, connRes := newTestService()
	defer vs.Close()

	// check that we get the data via the resources
	t.Run("simulate vsphere.datacenters[0].hosts[0].name", func(t *testing.T) {
		// simulate "vsphere.datacenters[0].hosts[0].name" where we expect "DC0_H0" as result

		// create vsphere resource
		dataResp, err := srv.GetData(&plugin.DataReq{
			Connection: connRes.Id,
			Resource:   "vsphere",
		})
		require.NoError(t, err)
		resourceId := string(dataResp.Data.Value)

		// fetch datacenters
		dataResp, err = srv.GetData(&plugin.DataReq{
			Connection: connRes.Id,
			Resource:   "vsphere",
			ResourceId: resourceId,
			Field:      "datacenters",
		})
		require.NoError(t, err)

		// simulator has one datacenter /DC0
		assert.Equal(t, 1, len(dataResp.Data.Array))

		// get datacenter details
		datacenterResourceID := string(dataResp.Data.Array[0].Value)
		dataResp, err = srv.GetData(&plugin.DataReq{
			Connection: connRes.Id,
			Resource:   "vsphere.datacenter",
			ResourceId: datacenterResourceID,
			Field:      "name",
		})
		require.NoError(t, err)
		assert.Equal(t, "DC0", string(dataResp.Data.Value))

		// get list of hosts
		dataResp, err = srv.GetData(&plugin.DataReq{
			Connection: connRes.Id,
			Resource:   "vsphere.datacenter",
			ResourceId: datacenterResourceID,
			Field:      "hosts",
		})
		require.NoError(t, err)
		assert.Equal(t, 4, len(dataResp.Data.Array))

		// we pick the first host on the first datacenter /DC0/host/DC0_H0/DC0_H0
		hostResourceID := string(dataResp.Data.Array[0].Value)
		dataResp, err = srv.GetData(&plugin.DataReq{
			Connection: connRes.Id,
			Resource:   "vsphere.host",
			ResourceId: hostResourceID,
			Field:      "name",
		})
		require.NoError(t, err)
		assert.Equal(t, "DC0_H0", string(dataResp.Data.Value))
	})
}

// TestVmAndDvsHardeningFields resolves the VM and distributed switch hardening
// fields through the runtime, proving each value lands on the field of the
// same name. Synthetic (vcsim): the expected values are the simulator's
// defaults.
func TestVmAndDvsHardeningFields(t *testing.T) {
	vs, srv, connRes := newTestService()
	defer vs.Close()

	dcs := rootField(t, srv, connRes.Id, "datacenters")
	require.NotEmpty(t, dcs.Data.Array)
	dcID := string(dcs.Data.Array[0].Value)

	vms := field(t, srv, connRes.Id, "vsphere.datacenter", dcID, "vms")
	require.NotEmpty(t, vms.Data.Array)
	vmID := string(vms.Data.Array[0].Value)
	// vcsim creates every VM at its default hardware version.
	assert.Equal(t, esx.HardwareVersion, string(field(t, srv, connRes.Id, "vsphere.vm", vmID, "hardwareVersion").Data.Value))
	// vcsim VMs carry no serial ports, so the list resolves empty, not null.
	serial := field(t, srv, connRes.Id, "vsphere.vm", vmID, "serialPorts")
	require.NotNil(t, serial.Data)
	assert.Empty(t, serial.Data.Array)

	// vcsim creates an uplink port group per switch, bound early and trunking
	// every VLAN.
	pgs := field(t, srv, connRes.Id, "vsphere.datacenter", dcID, "distributedPortGroups")
	var trunks [][]string
	for _, pg := range pgs.Data.Array {
		id := string(pg.Value)
		if string(field(t, srv, connRes.Id, "vsphere.vswitch.portgroup", id, "portBinding").Data.Value) != "earlyBinding" {
			continue
		}
		ranges := []string{}
		for _, r := range field(t, srv, connRes.Id, "vsphere.vswitch.portgroup", id, "vlanTrunkRanges").Data.Array {
			ranges = append(ranges, string(r.Value))
		}
		trunks = append(trunks, ranges)
	}
	assert.Contains(t, trunks, []string{"0-4094"})

	switches := field(t, srv, connRes.Id, "vsphere.datacenter", dcID, "distributedSwitches")
	require.NotEmpty(t, switches.Data.Array)
	dvsID := string(switches.Data.Array[0].Value)
	// vcsim keeps no health check configuration, so the switch reports false.
	hc := field(t, srv, connRes.Id, "vsphere.vswitch.dvs", dvsID, "healthCheckEnabled")
	require.NotNil(t, hc.Data)
	assert.Equal(t, []byte{0}, hc.Data.Value)
}

// nestedInventory is a vCenter with one datacenter at the root and one inside
// a folder, whose hosts, VMs, datastores and networks are in folders too. Both
// have a switch named DVS0. `govc find` on the same model lists the objects the
// tests expect.
func nestedInventory(t *testing.T) *vsimulator.VsphereSimulator {
	t.Helper()
	model := simulator.VPX()
	model.Datacenter = 2
	model.Folder = 1
	model.Host = 1
	model.ClusterHost = 2
	model.Machine = 1
	vs, err := vsimulator.NewModel(model)
	require.NoError(t, err)
	t.Cleanup(vs.Close)
	return vs
}

func names(t *testing.T, srv *Service, connID uint32, resource string, list *plugin.DataRes, name string) []string {
	t.Helper()
	out := []string{}
	for _, el := range list.Data.Array {
		out = append(out, string(field(t, srv, connID, resource, string(el.Value), name).Data.Value))
	}
	return out
}

// Measured: vcsim (govmomi 0.56) with the inventory above, compared with
// `govc find`, 2026-12-21.
func TestInventoryInsideFolders(t *testing.T) {
	vs := nestedInventory(t)
	srv := &Service{Service: plugin.NewService()}
	connRes, err := connectSimulator(vs, srv, &inventory.Config{})
	require.NoError(t, err)

	dcs := rootField(t, srv, connRes.Id, "datacenters")
	assert.ElementsMatch(t, []string{"/DC0", "/F0/DC1"}, names(t, srv, connRes.Id, "vsphere.datacenter", dcs, "inventoryPath"))

	switches := map[string]bool{}
	for _, dc := range dcs.Data.Array {
		id := string(dc.Value)
		get := func(name string) *plugin.DataRes {
			return field(t, srv, connRes.Id, "vsphere.datacenter", id, name)
		}
		dcName := string(get("name").Data.Value)
		assert.ElementsMatch(t, []string{dcName + "_H0", dcName + "_C0_H0", dcName + "_C0_H1"},
			names(t, srv, connRes.Id, "vsphere.host", get("hosts"), "name"))
		assert.ElementsMatch(t, []string{dcName + "_H0_VM0", dcName + "_C0_RP0_VM0"},
			names(t, srv, connRes.Id, "vsphere.vm", get("vms"), "name"))
		assert.Contains(t, names(t, srv, connRes.Id, "vsphere.vswitch.portgroup", get("distributedPortGroups"), "name"), dcName+"_DVPG0")

		dvs := get("distributedSwitches")
		assert.Equal(t, []string{"DVS0"}, names(t, srv, connRes.Id, "vsphere.vswitch.dvs", dvs, "name"))
		for _, moid := range names(t, srv, connRes.Id, "vsphere.vswitch.dvs", dvs, "moid") {
			switches[moid] = true
		}
	}
	// The switches share a name but are two objects.
	assert.Len(t, switches, 2)
}

// connectAsset runs the discovery and connects to the discovered asset with
// the given name, the way a scan does.
func connectAsset(t *testing.T, vs *vsimulator.VsphereSimulator, srv *Service, name string) *plugin.ConnectRes {
	t.Helper()
	res, err := connectSimulator(vs, srv, &inventory.Config{Discover: &inventory.Discovery{Targets: []string{"all"}}})
	require.NoError(t, err)
	for _, asset := range res.Inventory.Spec.Assets {
		if asset.Name == name {
			child, err := srv.Connect(&plugin.ConnectReq{Asset: asset}, nil)
			require.NoError(t, err)
			return child
		}
	}
	t.Fatalf("asset %s was not discovered", name)
	return nil
}

func singular(t *testing.T, srv *Service, connID uint32, resource string) string {
	t.Helper()
	res, err := srv.GetData(&plugin.DataReq{Connection: connID, Resource: resource})
	require.NoError(t, err)
	require.Empty(t, res.Error)
	return string(res.Data.Value)
}

// Measured: vcsim host 8.0.2 build 21997540, 2026-12-21. The host answers the
// same through vsphere.datacenters.hosts.
func TestHostAsset(t *testing.T) {
	vs := nestedInventory(t)
	srv := &Service{Service: plugin.NewService()}
	child := connectAsset(t, vs, srv, "DC1_C0_H0")
	assert.Equal(t, "vsphere.host", child.Root)

	id := singular(t, srv, child.Id, "vsphere.host")
	get := func(name string) *llx.Primitive {
		return field(t, srv, child.Id, "vsphere.host", id, name).Data
	}
	assert.Equal(t, "DC1_C0_H0", string(get("name").Value))
	assert.Equal(t, "VMware, Inc.", string(get("vendor").Value))
	assert.Len(t, get("firewallRulesets").Array, 42)
	assert.NotEmpty(t, get("datastores").Array)
	assert.NotEmpty(t, get("bootInfo").Value)
	assert.NotEmpty(t, get("dnsConfig").Value)
	cluster := string(get("cluster").Value)
	require.NotEmpty(t, cluster)
	assert.Equal(t, "DC1_C0", string(field(t, srv, child.Id, "vsphere.cluster", cluster, "name").Data.Value))
}

// Measured: vcsim, 2026-12-21. The VM answers the same through
// vsphere.datacenters.vms.
func TestVmAsset(t *testing.T) {
	vs := nestedInventory(t)
	srv := &Service{Service: plugin.NewService()}
	child := connectAsset(t, vs, srv, "DC1_C0_RP0_VM0")

	id := singular(t, srv, child.Id, "vsphere.vm")
	get := func(name string) *llx.Primitive {
		return field(t, srv, child.Id, "vsphere.vm", id, name).Data
	}
	assert.Equal(t, "DC1_C0_RP0_VM0", string(get("name").Value))
	assert.Equal(t, esx.HardwareVersion, string(get("hardwareVersion").Value))
	assert.Len(t, get("disks").Array, 1)
	host := string(get("host").Value)
	require.NotEmpty(t, host)
	assert.Contains(t, string(field(t, srv, child.Id, "vsphere.host", host, "name").Data.Value), "DC1_C0_H")

	nics := get("networkAdapters").Array
	require.Len(t, nics, 1)
	pg := field(t, srv, child.Id, "vsphere.vm.networkAdapter", string(nics[0].Value), "portGroup").Data
	require.NotEmpty(t, pg.Value)
	assert.Equal(t, "DC1_DVPG0", string(field(t, srv, child.Id, "vsphere.vswitch.portgroup", string(pg.Value), "name").Data.Value))
}

// On the vCenter itself there is no single host or VM to answer for.
func TestSingularResourcesNeedAnAsset(t *testing.T) {
	vs, srv, connRes := newTestService()
	defer vs.Close()
	for _, resource := range []string{"vsphere.host", "vsphere.vm"} {
		_, err := srv.GetData(&plugin.DataReq{Connection: connRes.Id, Resource: resource})
		assert.ErrorContains(t, err, "ambiguous", resource)
	}
}

// Measured: vcsim, 2026-12-21, compared with `govc find -type h` and
// `govc find -type m`.
func TestVsphereDiscovery(t *testing.T) {
	vs := nestedInventory(t)
	srv := &Service{Service: plugin.NewService()}

	for target, want := range map[string]map[string]int{
		"auto":          {"vmware-esxi": 6},
		"host-machines": {"vmware-esxi": 6},
		"instances":     {"vmware-vm": 4},
		"all":           {"vmware-esxi": 6, "vmware-vm": 4},
	} {
		res, err := connectSimulator(vs, srv, &inventory.Config{Discover: &inventory.Discovery{Targets: []string{target}}})
		require.NoError(t, err)
		assert.Equal(t, "vmware-vsphere", res.Asset.Platform.Name)

		got := map[string]int{}
		ids := map[string]bool{}
		for _, asset := range res.Inventory.Spec.Assets {
			got[asset.Platform.Name]++
			require.Len(t, asset.PlatformIds, 1)
			ids[asset.PlatformIds[0]] = true
		}
		assert.Equal(t, want, got, target)
		assert.Len(t, ids, len(res.Inventory.Spec.Assets), "every asset has its own platform ID")
	}
}

func TestParseCLIInsecure(t *testing.T) {
	srv := Init()

	tests := []struct {
		name  string
		flags map[string]*llx.Primitive
		want  bool
	}{
		{name: "flag absent verifies certificates", flags: nil, want: false},
		{name: "insecure false", flags: map[string]*llx.Primitive{"insecure": llx.BoolPrimitive(false)}, want: false},
		{name: "insecure true", flags: map[string]*llx.Primitive{"insecure": llx.BoolPrimitive(true)}, want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res, err := srv.ParseCLI(&plugin.ParseCLIReq{
				Connector: "vsphere",
				Args:      []string{"root@vcenter.example.com"},
				Flags:     tc.flags,
			})
			require.NoError(t, err)
			require.Len(t, res.Asset.Connections, 1)
			assert.Equal(t, tc.want, res.Asset.Connections[0].Insecure)
		})
	}
}

// Discovered VMs (and hosts) connect with a clone of the parent config, so they
// must keep its insecure setting or discovery fails on a self-signed vCenter.
func TestVsphereDiscoveryKeepsInsecure(t *testing.T) {
	vs, err := vsimulator.New()
	require.NoError(t, err)
	defer vs.Close()

	port, err := strconv.Atoi(vs.Server.URL.Port())
	require.NoError(t, err)

	srv := &Service{
		Service: plugin.NewService(),
	}

	resp, err := srv.Connect(&plugin.ConnectReq{
		Asset: &inventory.Asset{
			Connections: []*inventory.Config{
				{
					Type:     "vsphere",
					Host:     vs.Server.URL.Hostname(),
					Port:     int32(port),
					Insecure: true,
					Discover: &inventory.Discovery{
						Targets: []string{"instances"},
					},
					Credentials: []*vault.Credential{
						{
							Type:   vault.CredentialType_password,
							User:   vsimulator.Username,
							Secret: []byte(vsimulator.Password),
						},
					},
				},
			},
		},
	}, nil)
	require.NoError(t, err)
	require.NotNil(t, resp.Inventory)
	require.NotEmpty(t, resp.Inventory.Spec.Assets)
	for _, a := range resp.Inventory.Spec.Assets {
		require.Len(t, a.Connections, 1, a.Name)
		assert.True(t, a.Connections[0].Insecure, a.Name)
	}
}
