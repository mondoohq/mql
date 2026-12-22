// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/oracle/oci-go-sdk/v65/containerengine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestOkeSupportedKubernetesVersions(t *testing.T) {
	out := okeSupportedKubernetesVersions(&containerengine.ClusterOptions{
		KubernetesVersions: []string{"v1.34.2", "v1.35.0"},
	})

	assert.Equal(t, []any{"v1.34.2", "v1.35.0"}, out)
}

// A missing options document must read as "nothing supported" rather than
// null, so a version check against it fails instead of erroring or passing.
func TestOkeSupportedKubernetesVersionsNil(t *testing.T) {
	assert.Equal(t, []any{}, okeSupportedKubernetesVersions(nil))
	assert.Equal(t, []any{}, okeSupportedKubernetesVersions(&containerengine.ClusterOptions{}))
}

// Clusters in one region share one options fetch; another region or another
// connection gets its own.
func TestOkeSupportedVersionsEntry(t *testing.T) {
	first := okeSupportedVersionsEntry("1/us-ashburn-1")
	assert.Same(t, first, okeSupportedVersionsEntry("1/us-ashburn-1"))
	assert.NotSame(t, first, okeSupportedVersionsEntry("1/us-phoenix-1"))
	assert.NotSame(t, first, okeSupportedVersionsEntry("2/us-ashburn-1"))
}

// Synthetic: a cluster whose creator and updater are not users of the tenancy.
// An unknown creator must not be an error: an error on one field of a block is
// an error on the whole block, which takes the cluster's dates with it.
func TestOkeClusterUsersNotInTenancy(t *testing.T) {
	runtime := testRuntime()
	obj, err := CreateResource(runtime, "oci.identity", nil)
	require.NoError(t, err)
	ada := &mqlOciIdentityUser{MqlRuntime: runtime}
	ada.Id.Data = "ocid1.user.oc1..ada"
	obj.(*mqlOciIdentity).Users = plugin.TValue[[]any]{Data: []any{ada}, State: plugin.StateIsSet}

	for _, ocid := range []string{"", "ocid1.instance.oc1.iad.example", "ocid1.dynamicgroup.oc1..example", "ocid1.user.oc1..gone"} {
		cluster := &mqlOciOkeCluster{MqlRuntime: runtime}
		cluster.cacheCreatedByUserID = ocid
		cluster.cacheUpdatedByUserID = ocid

		created := cluster.GetCreatedByUser()
		require.NoError(t, created.Error, ocid)
		assert.True(t, created.IsNull(), ocid)
		updated := cluster.GetUpdatedByUser()
		require.NoError(t, updated.Error, ocid)
		assert.True(t, updated.IsNull(), ocid)
	}

	cluster := &mqlOciOkeCluster{MqlRuntime: runtime}
	cluster.cacheCreatedByUserID = "ocid1.user.oc1..ada"
	created := cluster.GetCreatedByUser()
	require.NoError(t, created.Error)
	assert.Same(t, ada, created.Data)
}

// Synthetic: a cluster configured with visibility subnet sets; no live target showed this.
func TestOkeServiceLbConfig(t *testing.T) {
	public, private, nsgs := okeServiceLbConfig(&containerengine.ServiceLbConfigDetails{
		BackendNsgIds: []string{"ocid1.networksecuritygroup.oc1.iad.backend"},
		LoadBalancerSubnetSets: []containerengine.LoadBalancerSubnetSetDetails{
			{Visibility: containerengine.LoadBalancerSubnetSetDetailsVisibilityPrivate, SubnetIds: []string{"ocid1.subnet.oc1.iad.privA", "ocid1.subnet.oc1.iad.privB"}},
			{Visibility: containerengine.LoadBalancerSubnetSetDetailsVisibilityPublic, SubnetIds: []string{"ocid1.subnet.oc1.iad.pub"}},
			{Visibility: "SOMETHING_ELSE", SubnetIds: []string{"ocid1.subnet.oc1.iad.other"}},
		},
	})

	assert.Equal(t, []string{"ocid1.subnet.oc1.iad.pub"}, public)
	assert.Equal(t, []string{"ocid1.subnet.oc1.iad.privA", "ocid1.subnet.oc1.iad.privB"}, private)
	assert.Equal(t, []string{"ocid1.networksecuritygroup.oc1.iad.backend"}, nsgs)
}

// Synthetic: a cluster with no service load balancer config at all.
func TestOkeServiceLbConfigNil(t *testing.T) {
	public, private, nsgs := okeServiceLbConfig(nil)
	assert.Empty(t, public)
	assert.Empty(t, private)
	assert.Empty(t, nsgs)
}

// Synthetic: the JSON shape the OKE API documents for serviceLbConfig decodes
// into the subnet sets the helper reads.
func TestOkeServiceLbConfigDecode(t *testing.T) {
	var opts containerengine.ClusterCreateOptions
	require.NoError(t, json.Unmarshal([]byte(`{
		"serviceLbConfig": {
			"backendNsgIds": ["ocid1.networksecuritygroup.oc1.iad.b"],
			"loadBalancerSubnetSets": [
				{"visibility": "PUBLIC", "subnetIds": ["ocid1.subnet.oc1.iad.pub"]},
				{"visibility": "PRIVATE", "subnetIds": ["ocid1.subnet.oc1.iad.priv"]}
			]
		}
	}`), &opts))

	public, private, nsgs := okeServiceLbConfig(opts.ServiceLbConfig)
	assert.Equal(t, []string{"ocid1.subnet.oc1.iad.pub"}, public)
	assert.Equal(t, []string{"ocid1.subnet.oc1.iad.priv"}, private)
	assert.Equal(t, []string{"ocid1.networksecuritygroup.oc1.iad.b"}, nsgs)
}

func TestOkeServiceLbSubnetIDs(t *testing.T) {
	// Synthetic: a cluster created with the legacy subnet list keeps reporting it.
	assert.Equal(t, []string{"ocid1.subnet.oc1.iad.legacy"},
		okeServiceLbSubnetIDs([]string{"ocid1.subnet.oc1.iad.legacy"}, []string{"ocid1.subnet.oc1.iad.pub"}, nil))

	// Synthetic: a cluster configured with subnet sets falls back to their
	// union, public first, without duplicates or empty ids.
	assert.Equal(t, []string{"ocid1.subnet.oc1.iad.pub", "ocid1.subnet.oc1.iad.priv"},
		okeServiceLbSubnetIDs(nil,
			[]string{"ocid1.subnet.oc1.iad.pub", ""},
			[]string{"ocid1.subnet.oc1.iad.priv", "ocid1.subnet.oc1.iad.pub"}))

	// Synthetic: no subnets configured anywhere.
	assert.Empty(t, okeServiceLbSubnetIDs(nil, nil, nil))
}
