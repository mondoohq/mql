// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLKEClusters(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-lke-clusters
		"/lke/clusters": page(
			`{"id":12345,"label":"lkecluster12345","region":"us-central","status":"ready","k8s_version":"1.31","tier":"standard","tags":["ecomm"],"created":"2019-09-12T21:25:30","updated":"2019-09-13T21:24:16","control_plane":{"high_availability":true,"audit_logs_enabled":false},"apl_enabled":false}`,
			// Synthetic: a cluster whose control plane ACL is off; no target showed this.
			`{"id":2,"label":"open","region":"us-central","status":"ready","k8s_version":"1.30","control_plane":{"high_availability":false}}`,
		),
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-lke-cluster-acl
		"/lke/clusters/12345/control_plane_acl": `{"acl":{"addresses":{"ipv4":["203.0.113.1","192.0.2.0/24"],"ipv6":["2001:db8:1234:abcd::/64"]},"enabled":true,"revision-id":"91391f47c46243829588918dfd62fcb5"}}`,
		"/lke/clusters/2/control_plane_acl":     `{"acl":{"addresses":null,"enabled":false}}`,
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-lke-cluster-pools
		"/lke/clusters/12345/pools": page(`{"id":456,"label":"pool-a","type":"g6-standard-4","count":2,"tags":["example tag"],"labels":{"example.com/my-app":"teams"},"taints":[{"effect":"NoSchedule","key":"example.com/my-app","value":"teamA"}],"autoscaler":{"enabled":true,"min":1,"max":4},"disk_encryption":"enabled","firewall_id":7,"nodes":[{"id":"123456","instance_id":5000,"status":"ready"},{"id":"123457","instance_id":null,"status":"not_ready"}]}`),
		"/networking/firewalls":     page(`{"id":7,"label":"pool-fw","status":"enabled","rules":{"inbound_policy":"DROP","outbound_policy":"ACCEPT"},"entities":[]}`),
		"/linode/instances":         page(`{"id":5000,"label":"node","region":"us-central","type":"g6-standard-4","status":"running"}`),
	})
	list := r.GetLkeClusters()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	c := list.Data[0].(*mqlLinodeLkeCluster)
	assert.Equal(t, "1.31", c.K8sVersion.Data)
	assert.True(t, c.HighAvailability.Data)
	assert.Equal(t, "standard", c.Tier.Data)

	enabled := c.GetControlPlaneAclEnabled()
	require.NoError(t, enabled.Error)
	assert.True(t, enabled.Data)
	assert.Equal(t, []any{"203.0.113.1", "192.0.2.0/24"}, c.GetControlPlaneAclIpv4().Data)
	assert.Equal(t, []any{"2001:db8:1234:abcd::/64"}, c.GetControlPlaneAclIpv6().Data)
	assert.Equal(t, 1, calls.get("/lke/clusters/12345/control_plane_acl"), "the ACL fields share one fetch")

	open := list.Data[1].(*mqlLinodeLkeCluster)
	assert.False(t, open.GetControlPlaneAclEnabled().Data)
	assert.Empty(t, open.GetControlPlaneAclIpv4().Data)
	assert.True(t, open.Tier.IsNull())

	pools := c.GetNodePools()
	require.NoError(t, pools.Error)
	require.Len(t, pools.Data, 1)
	p := pools.Data[0].(*mqlLinodeLkeClusterNodePool)
	assert.Equal(t, int64(2), p.Count.Data)
	assert.Equal(t, "pool-a", p.Label.Data)
	assert.Equal(t, map[string]any{"example.com/my-app": "teams"}, p.Labels.Data)
	assert.Equal(t, []any{map[string]any{"key": "example.com/my-app", "value": "teamA", "effect": "NoSchedule"}}, p.Taints.Data)
	assert.True(t, p.AutoscalerEnabled.Data)
	assert.Equal(t, int64(4), p.AutoscalerMax.Data)
	assert.True(t, p.K8sVersion.IsNull(), "a standard-tier pool has no own version")
	pid, err := p.id()
	require.NoError(t, err)
	assert.Equal(t, "linode.lkeCluster/12345/nodePool/456", pid)
	assert.Equal(t, p.MqlID(), pid, "id() matches the cache id the pool was created with")

	fw := p.GetFirewall()
	require.NoError(t, fw.Error)
	require.NotNil(t, fw.Data)
	assert.Equal(t, int64(7), fw.Data.Id.Data)

	nodes := p.GetNodes()
	require.NoError(t, nodes.Error)
	require.Len(t, nodes.Data, 1, "a node without an instance yet is skipped")
	assert.Equal(t, int64(5000), nodes.Data[0].(*mqlLinodeInstance).Id.Data)
}
