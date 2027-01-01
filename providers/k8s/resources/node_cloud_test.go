// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestParseNodeCloud(t *testing.T) {
	const azureVM = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-nodes/providers/Microsoft.Compute/virtualMachines/node-1"
	const azureVMSS = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/mc_rg_cluster_eastus/providers/Microsoft.Compute/virtualMachineScaleSets/aks-pool1-12345678-vmss/virtualMachines/3"
	const ocid = "ocid1.instance.oc1.iad.anuwcljrexample"

	tests := []struct {
		name       string
		providerID string
		labels     map[string]string
		want       nodeCloud
	}{
		// Synthetic: formats below follow the cloud controller managers'
		// providerID formats; no live cluster was available.
		{
			name:       "aws with zone",
			providerID: "aws:///us-east-1a/i-0123456789abcdef0",
			want:       nodeCloud{provider: "aws", region: "us-east-1", zone: "us-east-1a", instanceID: "i-0123456789abcdef0"},
		},
		{
			name:       "aws govcloud zone",
			providerID: "aws:///us-gov-west-1b/i-0123abcd",
			want:       nodeCloud{provider: "aws", region: "us-gov-west-1", zone: "us-gov-west-1b", instanceID: "i-0123abcd"},
		},
		{
			name:       "aws without zone",
			providerID: "aws:////i-0123456789abcdef0",
			want:       nodeCloud{provider: "aws", instanceID: "i-0123456789abcdef0"},
		},
		{
			name:       "aws local zone has no derivable region",
			providerID: "aws:///us-west-2-lax-1a/i-0123456789abcdef0",
			want:       nodeCloud{provider: "aws", zone: "us-west-2-lax-1a", instanceID: "i-0123456789abcdef0"},
		},
		{
			name:       "aws fargate node is not an EC2 instance",
			providerID: "aws:///us-east-1b/fargate-10.0.1.23",
			want:       nodeCloud{provider: "aws", region: "us-east-1", zone: "us-east-1b"},
		},
		{
			name:       "gce",
			providerID: "gce://my-project/us-central1-a/gke-cluster-default-pool-abcd1234-xyz0",
			want:       nodeCloud{provider: "gcp", account: "my-project", region: "us-central1", zone: "us-central1-a", instanceID: "gke-cluster-default-pool-abcd1234-xyz0"},
		},
		{
			name:       "azure virtual machine",
			providerID: "azure://" + azureVM,
			want:       nodeCloud{provider: "azure", account: "00000000-0000-0000-0000-000000000000", instanceID: azureVM},
		},
		{
			name:       "azure scale set instance with lower-case resource group",
			providerID: "azure://" + azureVMSS,
			want:       nodeCloud{provider: "azure", account: "00000000-0000-0000-0000-000000000000", instanceID: azureVMSS},
		},
		{
			name:       "oci bare ocid",
			providerID: ocid,
			want:       nodeCloud{provider: "oci", instanceID: ocid},
		},
		{
			name:       "oci with scheme",
			providerID: "oci://" + ocid,
			want:       nodeCloud{provider: "oci", instanceID: ocid},
		},
		{
			name:       "digitalocean",
			providerID: "digitalocean://123456789",
			want:       nodeCloud{provider: "digitalocean", instanceID: "123456789"},
		},
		{
			name:       "hetzner cloud",
			providerID: "hcloud://4711",
			want:       nodeCloud{provider: "hetzner", instanceID: "4711"},
		},
		{
			name:       "linode",
			providerID: "linode://12345",
			want:       nodeCloud{provider: "linode", instanceID: "12345"},
		},
		{
			name:       "vsphere",
			providerID: "vsphere://4237d3c4-5ad6-1f4c-8ad1-0a1b2c3d4e5f",
			want:       nodeCloud{provider: "vsphere", instanceID: "4237d3c4-5ad6-1f4c-8ad1-0a1b2c3d4e5f"},
		},
		{
			name:       "openstack",
			providerID: "openstack:///8f1c2d3e-0000-4000-8000-000000000001",
			want:       nodeCloud{provider: "openstack", instanceID: "8f1c2d3e-0000-4000-8000-000000000001"},
		},
		{
			name:       "openstack regional",
			providerID: "openstack://RegionOne/8f1c2d3e-0000-4000-8000-000000000001",
			want:       nodeCloud{provider: "openstack", region: "RegionOne", instanceID: "8f1c2d3e-0000-4000-8000-000000000001"},
		},
		{
			name:       "kind",
			providerID: "kind://docker/kind/kind-control-plane",
			want:       nodeCloud{provider: "kind"},
		},
		{
			name:       "k3s",
			providerID: "k3s://server-1",
			labels:     map[string]string{"node.kubernetes.io/instance-type": "k3s"},
			want:       nodeCloud{provider: "k3s", instanceType: "k3s"},
		},

		// Synthetic: malformed and missing providerIDs.
		{name: "empty", providerID: "", want: nodeCloud{}},
		{name: "unknown scheme", providerID: "example://abc", want: nodeCloud{}},
		{name: "no scheme", providerID: "i-0123456789abcdef0", want: nodeCloud{}},
		{name: "scheme only", providerID: "aws://", want: nodeCloud{}},
		{name: "aws too few segments", providerID: "aws://i-0123", want: nodeCloud{provider: "aws"}},
		{name: "aws too many segments", providerID: "aws:///us-east-1a/x/i-0123", want: nodeCloud{provider: "aws"}},
		{name: "gce missing zone", providerID: "gce://my-project//node", want: nodeCloud{provider: "gcp"}},
		{name: "gce too few segments", providerID: "gce://my-project/node", want: nodeCloud{provider: "gcp"}},
		{name: "azure not a virtual machine", providerID: "azure:///subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic", want: nodeCloud{provider: "azure"}},
		{name: "oci not an ocid", providerID: "oci://instance-1", want: nodeCloud{provider: "oci"}},
		{name: "digitalocean not numeric", providerID: "digitalocean://droplet-1", want: nodeCloud{provider: "digitalocean"}},
		{name: "openstack nested path", providerID: "openstack://RegionOne/a/b", want: nodeCloud{provider: "openstack"}},

		// Synthetic: labels.
		{
			name:       "labels override providerID region and zone",
			providerID: "aws:///us-east-1a/i-0123456789abcdef0",
			labels: map[string]string{
				"topology.kubernetes.io/region": "eu-west-1",
				"topology.kubernetes.io/zone":   "eu-west-1c",
			},
			want: nodeCloud{provider: "aws", region: "eu-west-1", zone: "eu-west-1c", instanceID: "i-0123456789abcdef0"},
		},
		{
			name: "GA labels win over deprecated labels",
			labels: map[string]string{
				"topology.kubernetes.io/region":            "westeurope",
				"failure-domain.beta.kubernetes.io/region": "old-region",
				"topology.kubernetes.io/zone":              "westeurope-1",
				"failure-domain.beta.kubernetes.io/zone":   "old-zone",
				"node.kubernetes.io/instance-type":         "Standard_D4s_v5",
				"beta.kubernetes.io/instance-type":         "old-type",
			},
			want: nodeCloud{region: "westeurope", zone: "westeurope-1", instanceType: "Standard_D4s_v5"},
		},
		{
			name: "deprecated labels when GA labels are missing",
			labels: map[string]string{
				"failure-domain.beta.kubernetes.io/region": "us-west-2",
				"failure-domain.beta.kubernetes.io/zone":   "us-west-2b",
				"beta.kubernetes.io/instance-type":         "m5.large",
			},
			want: nodeCloud{region: "us-west-2", zone: "us-west-2b", instanceType: "m5.large"},
		},
		{
			name:   "eks node group",
			labels: map[string]string{"eks.amazonaws.com/nodegroup": "ng-1"},
			want:   nodeCloud{nodePool: "ng-1"},
		},
		{
			name:   "gke node pool",
			labels: map[string]string{"cloud.google.com/gke-nodepool": "default-pool"},
			want:   nodeCloud{nodePool: "default-pool"},
		},
		{
			name:   "aks agent pool",
			labels: map[string]string{"kubernetes.azure.com/agentpool": "nodepool1"},
			want:   nodeCloud{nodePool: "nodepool1"},
		},
		{
			name:   "doks node pool",
			labels: map[string]string{"doks.digitalocean.com/node-pool": "pool-a"},
			want:   nodeCloud{nodePool: "pool-a"},
		},
		{
			name:   "karpenter node pool",
			labels: map[string]string{"karpenter.sh/nodepool": "general"},
			want:   nodeCloud{nodePool: "general"},
		},
		{
			name:   "managed node group wins over karpenter",
			labels: map[string]string{"karpenter.sh/nodepool": "general", "eks.amazonaws.com/nodegroup": "ng-1"},
			want:   nodeCloud{nodePool: "ng-1"},
		},
		{
			name:   "empty label value is unknown",
			labels: map[string]string{"topology.kubernetes.io/zone": "", "failure-domain.beta.kubernetes.io/zone": "z1"},
			want:   nodeCloud{zone: "z1"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, parseNodeCloud(tc.providerID, tc.labels))
		})
	}
}

func TestNodeCloudFieldsNullWhenUnknown(t *testing.T) {
	// Synthetic: a bare-metal node with no providerID and no cloud labels.
	node := &mqlK8sNode{}
	node.obj = &corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "metal-1"}}

	v, err := node.cloudProvider()
	require.NoError(t, err)
	assert.Equal(t, "", v)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, node.CloudProvider.State)

	_, err = node.instanceId()
	require.NoError(t, err)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, node.InstanceId.State)

	// Synthetic: a GKE node reports its values and leaves the state alone.
	node = &mqlK8sNode{}
	node.obj = &corev1.Node{
		ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"cloud.google.com/gke-nodepool": "default-pool"}},
		Spec:       corev1.NodeSpec{ProviderID: "gce://my-project/us-central1-a/node-1"},
	}
	v, err = node.cloudAccount()
	require.NoError(t, err)
	assert.Equal(t, "my-project", v)
	assert.Zero(t, node.CloudAccount.State&plugin.StateIsNull)

	v, err = node.nodePool()
	require.NoError(t, err)
	assert.Equal(t, "default-pool", v)
	assert.Zero(t, node.NodePool.State&plugin.StateIsNull)
}

// Synthetic: providerIDs in the cloud controller managers' formats; no live
// cluster was available.
func TestNodeCloudInstancePlatformID(t *testing.T) {
	tests := []struct {
		name       string
		providerID string
		want       string
	}{
		{"aws", "aws:///us-east-1a/i-0123456789abcdef0", nodeInstancePlatformIDPrefix + "aws/i-0123456789abcdef0"},
		{"aws without zone", "aws:////i-0123456789abcdef0", nodeInstancePlatformIDPrefix + "aws/i-0123456789abcdef0"},
		{"aws fargate has no instance", "aws:///us-east-1a/a1b2c3d4e5-0123456789abcdef/fargate-ip-10-0-1-2.ec2.internal", ""},
		{"gce", "gce://my-project/us-central1-a/gke-pool-1-abcd", nodeInstancePlatformIDPrefix + "gcp/my-project/us-central1-a/gke-pool-1-abcd"},
		{
			"azure compares without case",
			"azure:///subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/MC_rg_cluster_eastus/providers/Microsoft.Compute/virtualMachineScaleSets/aks-pool1-12345678-vmss/virtualMachines/3",
			nodeInstancePlatformIDPrefix + "azure/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/mc_rg_cluster_eastus/providers/microsoft.compute/virtualmachinescalesets/aks-pool1-12345678-vmss/virtualmachines/3",
		},
		{"a cloud whose instances are not assets", "digitalocean://12345", ""},
		{"kind", "kind://docker/kind/kind-worker", ""},
		{"none", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, nodeInstancePlatformID(tt.providerID))
		})
	}

	// Synthetic: a zone label that disagrees with the providerID changes the
	// node's reported zone, but must not change the id.
	gce := "gce://my-project/us-central1-a/gke-pool-1-abcd"
	relabelled := parseNodeCloud(gce, map[string]string{"topology.kubernetes.io/zone": "europe-west1-b"})
	assert.Equal(t, "europe-west1-b", relabelled.zone)
	assert.NotEqual(t, nodeInstancePlatformID(gce), relabelled.instancePlatformID(),
		"an id built with labels follows the label, which is why discovery does not use it")
	assert.Equal(t, nodeInstancePlatformIDPrefix+"gcp/my-project/us-central1-a/gke-pool-1-abcd", nodeInstancePlatformID(gce))
}
