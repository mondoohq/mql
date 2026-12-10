// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"regexp"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/k8s/connection/shared/distro"
)

// A cluster and its nodes run on cloud resources that other providers scan:
// the managed cluster (an EKS or GKE cluster) and the virtual machine under
// each node (an EC2 instance, a GCE instance, an Azure VM). Discovery records
// each as an anchored relationship (ADR 030) from the k8s asset to that
// resource's asset. The other end is a stub named by the platform id the
// cloud provider gives the resource, so the relationship resolves only when
// the same space holds that asset, and never makes one.
//
// The k8s provider cannot import the cloud providers, so the platform ids are
// spelled out here. Each names the function it must match; the tests pin the
// strings.

// The anchor resource types: the MQL resource on the cloud asset that the
// k8s asset runs on.
const (
	anchorAwsEc2Instance      = "aws.ec2.instance"
	anchorAwsEksCluster       = "aws.eks.cluster"
	anchorGcpComputeInstance  = "gcp.project.computeService.instance"
	anchorGcpGkeCluster       = "gcp.project.gkeService.cluster"
	anchorAzureVirtualMachine = "azure.subscription.computeService.vm"
)

// CloudHostAnchorTypes are the anchor resource types of the relationships
// from a cluster or node to the cloud resource it runs on.
var CloudHostAnchorTypes = []string{
	anchorAwsEc2Instance,
	anchorAwsEksCluster,
	anchorGcpComputeInstance,
	anchorGcpGkeCluster,
	anchorAzureVirtualMachine,
}

var awsAccountID = regexp.MustCompile(`^\d{12}$`)

// awsPartition is the ARN partition of an AWS region.
func awsPartition(region string) string {
	switch {
	case strings.HasPrefix(region, "cn-"):
		return "aws-cn"
	case strings.HasPrefix(region, "us-gov-"):
		return "aws-us-gov"
	default:
		return "aws"
	}
}

// awsEc2InstancePlatformID matches awsec2.MondooInstanceID in the os
// provider, which both AWS discovery and a scan of the instance itself use.
func awsEc2InstancePlatformID(account, region, instanceID string) string {
	return "//platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/" + account + "/regions/" + region + "/instances/" + instanceID
}

// awsEksClusterPlatformID matches MondooObjectID in the aws provider for an
// EKS cluster (service "eks", object type "cluster", id the cluster's name).
func awsEksClusterPlatformID(account, region, name string) string {
	return "//platformid.api.mondoo.app/runtime/aws/eks/v1/accounts/" + account + "/regions/" + region + "/cluster/" + name
}

// gcpResourcePlatformID matches connection.NewResourcePlatformID in the gcp
// provider. For a GCE instance region is its zone; for a GKE cluster, its
// location.
func gcpResourcePlatformID(service, project, region, objectType, name string) string {
	return "//platformid.api.mondoo.app/runtime/gcp/" + service + "/v1/projects/" + project + "/regions/" + region + "/" + objectType + "/" + name
}

// azureResourcePlatformID matches MondooAzureInstanceID in the azure
// provider: the ARM resource id, lowercased.
func azureResourcePlatformID(resourceID string) string {
	return "//platformid.api.mondoo.app/runtime/azure" + strings.ToLower(resourceID)
}

// cloudHostRelationship is the anchored relationship to the cloud resource
// with the platform id, anchored on its MQL resource. The API server reports
// the resource (the node's providerID, the cluster's identity), so the
// evidence is recorded.
func cloudHostRelationship(platformID, resourceType, resourceID string) *inventory.AssetRelationship {
	return &inventory.AssetRelationship{
		Asset:        &inventory.Asset{PlatformIds: []string{platformID}},
		ResourceType: resourceType,
		ResourceId:   resourceID,
		Evidence:     inventory.RelationshipEvidence_RELATIONSHIP_EVIDENCE_RECORDED,
	}
}

// nodeHostRelationship is the relationship from a node to the virtual
// machine it runs on, nil when its cloud identity does not name one. d is
// the cluster's distribution: an EC2 node's providerID names no account, so
// it is the cluster's. A node's providerID is what the node registered with,
// so where the cluster's identity names its GCP project or Azure
// subscription, a node that names another is related to nothing.
//
// The anchor is the VM's MQL resource id where the node can derive it: the
// instance's ARN, the VM's ARM id. A GCE instance's id is a number the node
// never sees, so its anchor is the instance's resource name
// (projects/<project>/zones/<zone>/instances/<name>).
func nodeHostRelationship(c nodeCloud, d *distro.Result) *inventory.AssetRelationship {
	if c.instanceID == "" {
		return nil
	}
	var account string
	if d != nil {
		account = d.Identity.Account
		if c.provider != "aws" && distro.CloudOf(d.Name) == c.provider && account != "" && !strings.EqualFold(account, c.account) {
			return nil
		}
	}
	switch c.provider {
	case "aws":
		if !awsAccountID.MatchString(account) || c.region == "" {
			return nil
		}
		arn := "arn:" + awsPartition(c.region) + ":ec2:" + c.region + ":" + account + ":instance/" + c.instanceID
		return cloudHostRelationship(awsEc2InstancePlatformID(account, c.region, c.instanceID), anchorAwsEc2Instance, arn)
	case "gcp":
		if c.account == "" || c.zone == "" {
			return nil
		}
		name := "projects/" + c.account + "/zones/" + c.zone + "/instances/" + c.instanceID
		return cloudHostRelationship(gcpResourcePlatformID("compute", c.account, c.zone, "instance", c.instanceID), anchorGcpComputeInstance, name)
	case "azure":
		return cloudHostRelationship(azureResourcePlatformID(c.instanceID), anchorAzureVirtualMachine, c.instanceID)
	}
	return nil
}

// clusterHostRelationship is the relationship from the cluster to the
// managed cluster it is in its cloud, nil when the distribution is not EKS
// or GKE or its identity is incomplete. An AKS cluster's ARM id needs its
// resource group, which nothing the cluster reports names.
//
// The anchor is the EKS cluster's ARN; a GKE cluster's MQL id is one the
// cluster never sees, so its anchor is its resource name
// (projects/<project>/locations/<location>/clusters/<name>).
func clusterHostRelationship(d *distro.Result) *inventory.AssetRelationship {
	if d == nil {
		return nil
	}
	id := d.Identity
	if id.ClusterName == "" || id.Region == "" {
		return nil
	}
	switch d.Name {
	case distro.EKS:
		if !awsAccountID.MatchString(id.Account) {
			return nil
		}
		arn := "arn:" + awsPartition(id.Region) + ":eks:" + id.Region + ":" + id.Account + ":cluster/" + id.ClusterName
		return cloudHostRelationship(awsEksClusterPlatformID(id.Account, id.Region, id.ClusterName), anchorAwsEksCluster, arn)
	case distro.GKE:
		if id.Account == "" {
			return nil
		}
		name := "projects/" + id.Account + "/locations/" + id.Region + "/clusters/" + id.ClusterName
		return cloudHostRelationship(gcpResourcePlatformID("gke", id.Account, id.Region, "cluster", id.ClusterName), anchorGcpGkeCluster, name)
	}
	return nil
}

// addHostRelationship adds r to the asset when there is one and it is valid.
func addHostRelationship(a *inventory.Asset, r *inventory.AssetRelationship) {
	if a == nil || r == nil || r.Validate() != nil {
		return
	}
	a.Relationships = append(a.Relationships, r)
}
