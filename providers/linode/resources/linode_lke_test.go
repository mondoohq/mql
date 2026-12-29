// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/linode/linodego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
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

// Synthetic: ACL shapes built by hand; no target showed these.
func TestAclUnrestricted(t *testing.T) {
	acl := func(enabled bool, ipv4, ipv6 []string) *linodego.LKEClusterControlPlaneACL {
		return &linodego.LKEClusterControlPlaneACL{
			Enabled:   enabled,
			Addresses: &linodego.LKEClusterControlPlaneACLAddresses{IPv4: ipv4, IPv6: ipv6},
		}
	}
	// Synthetic: nothing was read, so nothing is claimed.
	assert.Equal(t, llx.NilData, aclUnrestricted(nil))
	// Synthetic: a disabled ACL is open whatever its lists hold.
	assert.Equal(t, llx.BoolData(true), aclUnrestricted(acl(false, []string{"203.0.113.1"}, nil)))
	assert.Equal(t, llx.BoolData(true), aclUnrestricted(&linodego.LKEClusterControlPlaneACL{Enabled: false}))
	// Synthetic: an enabled ACL with an empty list allows nobody.
	assert.Equal(t, llx.BoolData(false), aclUnrestricted(acl(true, []string{}, []string{})))
	assert.Equal(t, llx.BoolData(false), aclUnrestricted(&linodego.LKEClusterControlPlaneACL{Enabled: true}))
	// Synthetic: an enabled ACL limited to documentation networks.
	assert.Equal(t, llx.BoolData(false), aclUnrestricted(acl(true, []string{"203.0.113.1", "192.0.2.0/24"}, []string{"2001:db8::/32"})))
	// Synthetic: a /0 network in either family opens the control plane.
	assert.Equal(t, llx.BoolData(true), aclUnrestricted(acl(true, []string{"192.0.2.0/24", "0.0.0.0/0"}, nil)))
	assert.Equal(t, llx.BoolData(true), aclUnrestricted(acl(true, []string{"192.0.2.0/24"}, []string{"::/0"})))
	// Synthetic: a /0 prefix written with another base address covers every address too.
	assert.Equal(t, llx.BoolData(true), aclUnrestricted(acl(true, []string{"192.0.2.0/0"}, nil)))
	// Synthetic: a single address that only looks like the any-address is one host, and an unreadable entry opens nothing.
	assert.Equal(t, llx.BoolData(false), aclUnrestricted(acl(true, []string{"0.0.0.0", "not-an-address"}, nil)))
}

// Synthetic: version ids in the shapes `1.31`, `1.31.8` and `v1.31.8+lke5`;
// no target showed these.
func TestParseK8sVersion(t *testing.T) {
	v, ok := parseK8sVersion("1.31")
	require.True(t, ok)
	assert.Equal(t, [4]int{1, 31, 0, 0}, v)
	v, ok = parseK8sVersion("v1.31.8+lke5")
	require.True(t, ok)
	assert.Equal(t, [4]int{1, 31, 8, 5}, v)
	v, ok = parseK8sVersion("1.31.8")
	require.True(t, ok)
	assert.Equal(t, [4]int{1, 31, 8, 0}, v)
	for _, bad := range []string{"", "1", "latest", "1.x", "1.2.3.4", "-1.2"} {
		_, ok := parseK8sVersion(bad)
		assert.False(t, ok, bad)
	}
}

func TestLatestK8sVersion(t *testing.T) {
	// Synthetic: 1.10 is above 1.9 by number, below it as text.
	assert.Equal(t, "1.10", latestK8sVersion([]string{"1.9", "1.10", "1.8"}))
	assert.Equal(t, "1.10", latestK8sVersion([]string{"1.10", "1.9"}))
	// Synthetic: the major number decides before the minor.
	assert.Equal(t, "2.0", latestK8sVersion([]string{"1.34", "2.0", "1.9"}))
	// Synthetic: patch and build number break ties, by number.
	assert.Equal(t, "v1.31.10+lke1", latestK8sVersion([]string{"v1.31.9+lke3", "v1.31.10+lke1", "v1.31.1+lke4"}))
	assert.Equal(t, "v1.31.8+lke10", latestK8sVersion([]string{"v1.31.8+lke9", "v1.31.8+lke10"}))
	// Synthetic: ids that do not parse are skipped, not ranked.
	assert.Equal(t, "1.31", latestK8sVersion([]string{"latest", "1.31", "zz"}))
	// Synthetic: an empty list and a list with nothing to compare have no latest version.
	assert.Equal(t, "", latestK8sVersion(nil))
	assert.Equal(t, "", latestK8sVersion([]string{"latest", ""}))
}

func TestK8sVersionOffered(t *testing.T) {
	// Synthetic: the cluster's version is in the list.
	assert.Equal(t, llx.BoolData(true), k8sVersionOffered("1.32", []string{"1.33", "1.32"}))
	// Synthetic: the list was read and does not hold the version.
	assert.Equal(t, llx.BoolData(false), k8sVersionOffered("1.29", []string{"1.33", "1.32"}))
	// Synthetic: a longer id that starts with the version is another version.
	assert.Equal(t, llx.BoolData(false), k8sVersionOffered("1.3", []string{"1.33", "1.32"}))
	// Synthetic: an empty list says nothing about the version.
	assert.Equal(t, llx.NilData, k8sVersionOffered("1.32", nil))
	assert.Equal(t, llx.NilData, k8sVersionOffered("1.32", []string{}))
	// Synthetic: a cluster that reports no version.
	assert.Equal(t, llx.NilData, k8sVersionOffered("", []string{"1.33"}))
}

// Synthetic: clusters of both tiers and one without a tier, with version
// lists written for the test; no target showed these.
func TestLKEClusterVersionSupport(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/lke/clusters": page(
			`{"id":1,"label":"current","region":"us-central","status":"ready","k8s_version":"1.10","tier":"standard","control_plane":{}}`,
			`{"id":2,"label":"withdrawn","region":"us-central","status":"ready","k8s_version":"1.8","tier":"standard","control_plane":{}}`,
			// The standard list holds this version, the enterprise list does not.
			`{"id":3,"label":"enterprise-old","region":"us-central","status":"ready","k8s_version":"1.9","tier":"enterprise","control_plane":{}}`,
			`{"id":4,"label":"enterprise-current","region":"us-central","status":"ready","k8s_version":"v1.31.8+lke5","tier":"enterprise","control_plane":{}}`,
			`{"id":5,"label":"no-tier","region":"us-central","status":"ready","k8s_version":"1.10","control_plane":{}}`,
		),
		"/lke/versions":                  page(`{"id":"1.9"}`, `{"id":"1.10"}`),
		"/lke/tiers/enterprise/versions": page(`{"id":"v1.31.8+lke5","tier":"enterprise"}`, `{"id":"v1.31.10+lke1","tier":"enterprise"}`),
	})
	list := r.GetLkeClusters()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 5)
	cluster := func(i int) *mqlLinodeLkeCluster { return list.Data[i].(*mqlLinodeLkeCluster) }

	current := cluster(0).GetK8sVersionSupported()
	require.NoError(t, current.Error)
	assert.False(t, current.IsNull())
	assert.True(t, current.Data)
	assert.Equal(t, "1.10", cluster(0).GetLatestK8sVersion().Data)

	withdrawn := cluster(1).GetK8sVersionSupported()
	require.NoError(t, withdrawn.Error)
	assert.False(t, withdrawn.IsNull(), "a version the list does not hold is false, not null")
	assert.False(t, withdrawn.Data)
	assert.Equal(t, "1.10", cluster(1).GetLatestK8sVersion().Data)

	entOld := cluster(2).GetK8sVersionSupported()
	require.NoError(t, entOld.Error)
	assert.False(t, entOld.IsNull())
	assert.False(t, entOld.Data, "an enterprise cluster is compared with the enterprise versions only")
	assert.Equal(t, "v1.31.10+lke1", cluster(2).GetLatestK8sVersion().Data)

	entCurrent := cluster(3).GetK8sVersionSupported()
	require.NoError(t, entCurrent.Error)
	assert.True(t, entCurrent.Data)

	noTier := cluster(4).GetK8sVersionSupported()
	require.NoError(t, noTier.Error)
	assert.True(t, noTier.IsNull(), "a cluster without a tier is not judged against the standard versions")
	latest := cluster(4).GetLatestK8sVersion()
	require.NoError(t, latest.Error)
	assert.True(t, latest.IsNull())

	assert.Equal(t, 1, calls.get("/lke/versions"), "the standard versions are read once for every cluster")
	assert.Equal(t, 1, calls.get("/lke/tiers/enterprise/versions"), "the enterprise versions are read once for every cluster")
}

// Synthetic: LKE lists no version at all; no target showed this.
func TestLKEClusterVersionSupportEmptyCatalog(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{
		"/lke/clusters": page(`{"id":1,"label":"a","region":"us-central","status":"ready","k8s_version":"1.31","tier":"standard","control_plane":{}}`),
		"/lke/versions": page(),
	})
	c := r.GetLkeClusters().Data[0].(*mqlLinodeLkeCluster)
	supported := c.GetK8sVersionSupported()
	require.NoError(t, supported.Error)
	assert.True(t, supported.IsNull(), "an empty list is null, not an unsupported version")
	latest := c.GetLatestK8sVersion()
	require.NoError(t, latest.Error)
	assert.True(t, latest.IsNull())
}

// Synthetic: the version list is refused. The refusal is an error on every
// cluster, and it is asked once.
func TestLKEClusterVersionSupportRefused(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/lke/clusters": page(
			`{"id":1,"label":"a","region":"us-central","status":"ready","k8s_version":"1.31","tier":"standard","control_plane":{}}`,
			`{"id":2,"label":"b","region":"us-central","status":"ready","k8s_version":"1.30","tier":"standard","control_plane":{}}`,
		),
		"/lke/versions": `!403 {"errors":[{"reason":"Unauthorized"}]}`,
	})
	list := r.GetLkeClusters()
	require.NoError(t, list.Error)
	for _, x := range list.Data {
		c := x.(*mqlLinodeLkeCluster)
		supported := c.GetK8sVersionSupported()
		require.Error(t, supported.Error)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(supported.Error))
		var lerr *llx.Error
		require.True(t, errors.As(supported.Error, &lerr))
		assert.Equal(t, []string{"lke:read_only"}, lerr.Permissions)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(c.GetLatestK8sVersion().Error))
	}
	assert.Equal(t, 1, calls.get("/lke/versions"), "a refused list is not asked again per cluster or field")
}

func TestLKEClusterAPIEndpointsAndACLPredicate(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/lke/clusters": page(
			`{"id":1,"label":"limited","region":"us-central","status":"ready","k8s_version":"1.31","tier":"standard","control_plane":{}}`,
			`{"id":2,"label":"wide","region":"us-central","status":"ready","k8s_version":"1.31","tier":"standard","control_plane":{}}`,
			`{"id":3,"label":"refused","region":"us-central","status":"ready","k8s_version":"1.31","tier":"standard","control_plane":{}}`,
		),
		// Synthetic: the field set of https://techdocs.akamai.com/linode-api/reference/get-lke-cluster-api-endpoints
		// with documentation addresses; no target showed this.
		"/lke/clusters/1/api-endpoints": page(`{"endpoint":"https://192.0.2.1:6443"}`, `{"endpoint":"https://192.0.2.1:443"}`),
		"/lke/clusters/2/api-endpoints": page(),
		"/lke/clusters/3/api-endpoints": `!403 {"errors":[{"reason":"Unauthorized"}]}`,
		// Synthetic: an enabled ACL with one network, an enabled ACL that allows every IPv6 address, and a refused read.
		"/lke/clusters/1/control_plane_acl": `{"acl":{"addresses":{"ipv4":["192.0.2.0/24"],"ipv6":[]},"enabled":true}}`,
		"/lke/clusters/2/control_plane_acl": `{"acl":{"addresses":{"ipv4":["192.0.2.0/24"],"ipv6":["::/0"]},"enabled":true}}`,
		"/lke/clusters/3/control_plane_acl": `!403 {"errors":[{"reason":"Unauthorized"}]}`,
	})
	list := r.GetLkeClusters()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 3)

	limited := list.Data[0].(*mqlLinodeLkeCluster)
	endpoints := limited.GetApiEndpoints()
	require.NoError(t, endpoints.Error)
	assert.Equal(t, []any{"https://192.0.2.1:6443", "https://192.0.2.1:443"}, endpoints.Data)
	open := limited.GetControlPlaneAclUnrestricted()
	require.NoError(t, open.Error)
	assert.False(t, open.IsNull())
	assert.False(t, open.Data)
	assert.True(t, limited.GetControlPlaneAclEnabled().Data)
	assert.Equal(t, 1, calls.get("/lke/clusters/1/control_plane_acl"), "the predicate shares the ACL fetch")

	wide := list.Data[1].(*mqlLinodeLkeCluster)
	none := wide.GetApiEndpoints()
	require.NoError(t, none.Error)
	assert.Equal(t, []any{}, none.Data)
	assert.True(t, wide.GetControlPlaneAclUnrestricted().Data)

	refused := list.Data[2].(*mqlLinodeLkeCluster)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(refused.GetApiEndpoints().Error))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(refused.GetControlPlaneAclUnrestricted().Error), "a refused ACL read is an error, not an open control plane")
}
