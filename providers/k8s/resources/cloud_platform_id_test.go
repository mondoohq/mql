// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/k8s/connection/shared/distro"
	"go.mondoo.com/mql/providers/os/id/awsec2"
	"go.mondoo.com/mql/providers/os/id/azcompute"
)

// The expected strings are written out in full rather than built with the
// helpers under test: they are what the aws, gcp and azure providers emit for
// the same objects, and a change to either side must fail here.

func TestNodeCloudPlatformID(t *testing.T) {
	const account = "111122223333"
	const azureVM = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/RG-Nodes/providers/Microsoft.Compute/virtualMachines/Node-1"
	const azureVMSS = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/mc_rg_cluster_eastus/providers/Microsoft.Compute/virtualMachineScaleSets/aks-pool1-12345678-vmss/virtualMachines/3"

	tests := []struct {
		name       string
		providerID string
		labels     map[string]string
		awsAccount string
		want       string
	}{
		// Synthetic: providerID formats of the cloud controller managers; no
		// live cluster was available.
		{
			name:       "aws: region from the availability zone",
			providerID: "aws:///us-east-1a/i-0123456789abcdef0",
			awsAccount: account,
			want:       "//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/111122223333/regions/us-east-1/instances/i-0123456789abcdef0",
		},
		{
			name:       "aws: the zone wins over a region label that disagrees",
			providerID: "aws:///eu-west-1b/i-0123456789abcdef0",
			labels:     map[string]string{"topology.kubernetes.io/region": "us-east-1"},
			awsAccount: account,
			want:       "//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/111122223333/regions/eu-west-1/instances/i-0123456789abcdef0",
		},
		{
			name:       "aws: local zone takes the region label it belongs to",
			providerID: "aws:///us-west-2-lax-1a/i-0123456789abcdef0",
			labels:     map[string]string{"topology.kubernetes.io/region": "us-west-2"},
			awsAccount: account,
			want:       "//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/111122223333/regions/us-west-2/instances/i-0123456789abcdef0",
		},
		{
			name:       "aws: local zone with a region label of another region is null",
			providerID: "aws:///us-west-2-lax-1a/i-0123456789abcdef0",
			labels:     map[string]string{"topology.kubernetes.io/region": "us-east-1"},
			awsAccount: account,
		},
		{
			name:       "aws: local zone without a region label is null",
			providerID: "aws:///us-west-2-lax-1a/i-0123456789abcdef0",
			awsAccount: account,
		},
		{
			name:       "aws: no zone, region label",
			providerID: "aws:////i-0123456789abcdef0",
			labels:     map[string]string{"topology.kubernetes.io/region": "ap-southeast-2"},
			awsAccount: account,
			want:       "//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/111122223333/regions/ap-southeast-2/instances/i-0123456789abcdef0",
		},
		{
			name:       "aws: no zone and a region label that is no AWS region is null",
			providerID: "aws:////i-0123456789abcdef0",
			labels:     map[string]string{"topology.kubernetes.io/region": "rack-7"},
			awsAccount: account,
		},
		{
			name:       "aws: unknown account is null",
			providerID: "aws:///us-east-1a/i-0123456789abcdef0",
		},
		{
			name:       "aws: malformed account is null",
			providerID: "aws:///us-east-1a/i-0123456789abcdef0",
			awsAccount: "aws.account/111122223333",
		},
		{
			name:       "aws: fargate node is null",
			providerID: "aws:///us-east-1b/fargate-10.0.1.23",
			awsAccount: account,
		},
		{
			name:       "gce: zone goes into the regions segment, instance name last",
			providerID: "gce://my-project/us-central1-a/gke-cluster-default-pool-abcd1234-xyz0",
			want:       "//platformid.api.mondoo.app/runtime/gcp/compute/v1/projects/my-project/regions/us-central1-a/instance/gke-cluster-default-pool-abcd1234-xyz0",
		},
		{
			name:       "gce: missing instance name is null",
			providerID: "gce://my-project/us-central1-a/",
		},
		{
			name:       "azure: virtual machine, lower-cased",
			providerID: "azure://" + azureVM,
			want:       "//platformid.api.mondoo.app/runtime/azure/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/rg-nodes/providers/microsoft.compute/virtualmachines/node-1",
		},
		{
			name:       "azure: scale set instance is null",
			providerID: "azure://" + azureVMSS,
		},
		{
			name:       "azure: not a virtual machine is null",
			providerID: "azure:///subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic",
		},
		{
			name:       "other cloud is null",
			providerID: "digitalocean://123456",
		},
		{
			name: "no providerID is null",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, nodeCloudPlatformID(tt.providerID, tt.labels, tt.awsAccount))
		})
	}
}

// The os provider's functions are what an agent on the VM reports for AWS
// and Azure, and what the aws and azure providers' discovery uses.
func TestNodeCloudPlatformIDMatchesOsProvider(t *testing.T) {
	assert.Equal(t,
		awsec2.MondooInstanceID("111122223333", "us-east-1", "i-0123456789abcdef0"),
		nodeCloudPlatformID("aws:///us-east-1a/i-0123456789abcdef0", nil, "111122223333"))

	const vm = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/RG-Nodes/providers/Microsoft.Compute/virtualMachines/Node-1"
	assert.Equal(t, azcompute.MondooAzureInstanceID(vm), nodeCloudPlatformID("azure://"+vm, nil, ""))
}

func TestClusterCloudPlatformID(t *testing.T) {
	tests := []struct {
		name string
		in   *distro.Result
		want string
	}{
		// Synthetic: identities as the kubeconfig of `aws eks update-kubeconfig`
		// and `gcloud container clusters get-credentials` gives them.
		{
			name: "eks",
			in:   &distro.Result{Name: distro.EKS, Identity: distro.Identity{ClusterName: "prod", Region: "eu-central-1", Account: "111122223333"}},
			want: "//platformid.api.mondoo.app/runtime/aws/eks/v1/accounts/111122223333/regions/eu-central-1/cluster/prod",
		},
		{
			name: "gke regional",
			in:   &distro.Result{Name: distro.GKE, Identity: distro.Identity{ClusterName: "prod", Region: "us-central1", Account: "my-project"}},
			want: "//platformid.api.mondoo.app/runtime/gcp/gke/v1/projects/my-project/regions/us-central1/cluster/prod",
		},
		{
			name: "gke zonal location still goes into the regions segment",
			in:   &distro.Result{Name: distro.GKE, Identity: distro.Identity{ClusterName: "prod", Region: "us-central1-a", Account: "my-project"}},
			want: "//platformid.api.mondoo.app/runtime/gcp/gke/v1/projects/my-project/regions/us-central1-a/cluster/prod",
		},
		{
			name: "eks without account is null",
			in:   &distro.Result{Name: distro.EKS, Identity: distro.Identity{ClusterName: "prod", Region: "eu-central-1"}},
		},
		{
			name: "eks without region is null",
			in:   &distro.Result{Name: distro.EKS, Identity: distro.Identity{ClusterName: "prod", Account: "111122223333"}},
		},
		{
			name: "eks with a malformed account is null",
			in:   &distro.Result{Name: distro.EKS, Identity: distro.Identity{ClusterName: "prod", Region: "eu-central-1", Account: "my-project"}},
		},
		{
			name: "gke without cluster name is null",
			in:   &distro.Result{Name: distro.GKE, Identity: distro.Identity{Region: "us-central1", Account: "my-project"}},
		},
		{
			name: "aks is not linked",
			in:   &distro.Result{Name: distro.AKS, Identity: distro.Identity{ClusterName: "prod", Region: "eastus", Account: "00000000-0000-0000-0000-000000000000"}},
		},
		{
			name: "eks-d outside AWS is null",
			in:   &distro.Result{Name: distro.EKSD, Identity: distro.Identity{ClusterName: "prod", Region: "eu-central-1", Account: "111122223333"}},
		},
		{
			name: "no result is null",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, clusterCloudPlatformID(tt.in))
		})
	}
}

func TestAwsAccountOf(t *testing.T) {
	assert.Equal(t, "111122223333", awsAccountOf(&distro.Result{Name: distro.EKS, Identity: distro.Identity{Account: "111122223333"}}))
	// a GCP project is not an AWS account
	assert.Empty(t, awsAccountOf(&distro.Result{Name: distro.GKE, Identity: distro.Identity{Account: "my-project"}}))
	assert.Empty(t, awsAccountOf(nil))
}
