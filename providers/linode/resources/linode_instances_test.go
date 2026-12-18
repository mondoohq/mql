// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-linode-instances
const instanceJSON = `{"id":123,"label":"linode123","region":"us-east","image":"linode/debian10","type":"g6-standard-1","status":"running","hypervisor":"kvm","ipv4":["203.0.113.1","192.0.2.1"],"ipv6":"c001:d00d::1337/128","tags":["example tag"],"created":"2018-01-01T00:01:01","updated":"2018-01-01T00:01:01","backups":{"available":true,"enabled":true,"last_successful":"2018-01-01T00:01:01","schedule":{"day":"Saturday","window":"W22"}},"watchdog_enabled":true,"disk_encryption":"enabled","has_user_data":true,"lke_cluster_id":null,"maintenance_policy":"linode/migrate"}`

// Synthetic: an LKE node without backups and without an image; no target showed this.
const instanceLKENode = `{"id":456,"label":"lke-node","region":"us-east","image":null,"type":"g6-standard-2","status":"running","ipv4":["192.0.2.5"],"ipv6":"","tags":[],"backups":{"available":false,"enabled":false,"last_successful":null,"schedule":{"day":null,"window":null}},"watchdog_enabled":true,"disk_encryption":"disabled","lke_cluster_id":12345}`

// Synthetic: instanceJSON and instanceLKENode, with firewalls attached
// directly and through an interface.
func TestInstances(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{
		"/linode/instances": page(instanceJSON, instanceLKENode),
		"/networking/firewalls": page(
			// Attached directly.
			`{"id":1,"label":"direct","status":"enabled","rules":{"inbound_policy":"DROP","outbound_policy":"ACCEPT"},"entities":[{"id":123,"label":"linode123","type":"linode","url":"/v4/linode/instances/123","parent_entity":null}]}`,
			// Attached to an interface of instance 123.
			`{"id":2,"label":"iface","status":"enabled","rules":{"inbound_policy":"DROP","outbound_policy":"ACCEPT"},"entities":[{"id":99,"label":"eth0","type":"linode_interface","url":"/v4/linode/instances/123/interfaces/99","parent_entity":{"id":123,"label":"linode123","type":"linode","url":"/v4/linode/instances/123"}}]}`,
			// Attached to something else.
			`{"id":3,"label":"nb","status":"enabled","rules":{"inbound_policy":"DROP","outbound_policy":"ACCEPT"},"entities":[{"id":123,"label":"nb","type":"nodebalancer","url":"/v4/nodebalancers/123","parent_entity":null}]}`,
		),
		"/volumes": page(
			`{"id":11,"label":"attached","status":"active","region":"us-east","size":20,"linode_id":123,"encryption":"enabled"}`,
			`{"id":12,"label":"detached","status":"active","region":"us-east","size":20,"linode_id":null,"encryption":"disabled"}`,
		),
		"/lke/clusters": page(`{"id":12345,"label":"cluster","region":"us-east","status":"ready","k8s_version":"1.31","control_plane":{"high_availability":true}}`),
	})
	list := r.GetInstances()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	inst := list.Data[0].(*mqlLinodeInstance)
	assert.Equal(t, int64(123), inst.Id.Data)
	assert.Equal(t, "us-east", inst.Region.Data)
	assert.Equal(t, "linode/debian10", inst.Image.Data)
	assert.Equal(t, []any{"203.0.113.1", "192.0.2.1"}, inst.Ipv4.Data)
	assert.True(t, inst.BackupsEnabled.Data)
	assert.Equal(t, "Saturday", inst.BackupsScheduleDay.Data)
	assert.Equal(t, "W22", inst.BackupsScheduleWindow.Data)
	assert.Equal(t, 2018, inst.LastBackupAt.Data.Year())
	assert.Equal(t, true, inst.DiskEncrypted.Data)
	assert.True(t, inst.HasUserData.Data)

	fws := inst.GetFirewalls()
	require.NoError(t, fws.Error)
	ids := []int64{}
	for _, f := range fws.Data {
		ids = append(ids, f.(*mqlLinodeFirewall).Id.Data)
	}
	assert.Equal(t, []int64{1, 2}, ids, "direct and interface attachments count, a NodeBalancer with the same id does not")

	vols := inst.GetVolumes()
	require.NoError(t, vols.Error)
	require.Len(t, vols.Data, 1)
	assert.Equal(t, int64(11), vols.Data[0].(*mqlLinodeVolume).Id.Data)

	assert.True(t, inst.GetLkeCluster().IsNull(), "an instance that is not an LKE node has no cluster")

	node := list.Data[1].(*mqlLinodeInstance)
	assert.False(t, node.BackupsEnabled.Data)
	assert.True(t, node.LastBackupAt.IsNull())
	assert.True(t, node.Image.IsNull())
	cl := node.GetLkeCluster()
	require.NoError(t, cl.Error)
	require.NotNil(t, cl.Data)
	assert.Equal(t, int64(12345), cl.Data.Id.Data)
	fws = node.GetFirewalls()
	require.NoError(t, fws.Error)
	assert.Empty(t, fws.Data)
}

// Synthetic: a nil address the SDK can hand back, and no addresses.
func TestIPStrings(t *testing.T) {
	a := net.ParseIP("192.0.2.1")
	assert.Equal(t, []string{"192.0.2.1"}, ipStrings([]*net.IP{nil, &a}))
	assert.Empty(t, ipStrings(nil))
}
