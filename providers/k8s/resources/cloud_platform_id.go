// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"regexp"
	"strings"

	"go.mondoo.com/mql/providers/k8s/connection/shared/distro"
)

// The platform IDs below are the ones the aws, gcp and azure providers give
// the same cloud objects, so that a node or cluster found through Kubernetes
// and the one found through its cloud share an ID. The k8s provider does not
// depend on those providers; each format names the function it copies and is
// pinned byte for byte in cloud_platform_id_test.go.
const platformIDPrefix = "//platformid.api.mondoo.app/runtime/"

var (
	awsAccountID = regexp.MustCompile(`^\d{12}$`)
	awsRegion    = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-\d+$`)
	// a virtual machine that is not a scale set instance
	azureStandaloneVM = regexp.MustCompile(`(?i)^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Compute/virtualMachines/[^/]+$`)
)

// awsEC2InstancePlatformID is providers/os/id/awsec2.MondooInstanceID, which
// the aws provider's EC2 discovery uses.
func awsEC2InstancePlatformID(account, region, instanceID string) string {
	return platformIDPrefix + "aws/ec2/v1/accounts/" + account + "/regions/" + region + "/instances/" + instanceID
}

// awsObjectPlatformID is MondooObjectID in providers/aws/resources/discovery_conversion.go,
// which the aws provider's discovery uses for EKS clusters.
func awsObjectPlatformID(service, account, region, objectType, id string) string {
	return platformIDPrefix + "aws/" + service + "/v1/accounts/" + account + "/regions/" + region + "/" + objectType + "/" + id
}

// gcpResourcePlatformID is NewResourcePlatformID in providers/gcp/connection/platform.go,
// which the gcp provider's discovery uses for compute instances (with the
// zone as region) and GKE clusters (with the cluster's location).
func gcpResourcePlatformID(service, project, region, objectType, name string) string {
	return platformIDPrefix + "gcp/" + service + "/v1/projects/" + project + "/regions/" + region + "/" + objectType + "/" + name
}

// azurePlatformID is MondooAzureInstanceID in providers/azure/resources/discovery.go,
// which the azure provider's discovery uses for virtual machines.
func azurePlatformID(armID string) string {
	return platformIDPrefix + "azure" + strings.ToLower(armID)
}

// nodeCloudPlatformID returns the platform ID the cloud provider's own scan
// gives the node's machine, or "" when it cannot be built exactly.
// awsAccount is the AWS account of the cluster, needed for EC2 nodes, whose
// providerID does not name the account.
func nodeCloudPlatformID(providerID string, labels map[string]string, awsAccount string) string {
	scheme, rest, ok := strings.Cut(providerID, "://")
	if !ok {
		return ""
	}
	switch scheme {
	case "aws":
		// "/<zone>/<instance-id>" or "//<instance-id>"
		parts := strings.Split(rest, "/")
		if len(parts) != 3 || parts[0] != "" || !awsInstanceID.MatchString(parts[2]) {
			return ""
		}
		if !awsAccountID.MatchString(awsAccount) {
			return ""
		}
		region := awsNodeRegion(parts[1], labels)
		if region == "" {
			return ""
		}
		return awsEC2InstancePlatformID(awsAccount, region, parts[2])
	case "gce":
		parts := strings.Split(rest, "/")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return ""
		}
		return gcpResourcePlatformID("compute", parts[0], parts[1], "instance", parts[2])
	case "azure":
		// The azure provider discovers virtual machines, not the instances
		// of a scale set, so those have no platform ID to match.
		if !azureStandaloneVM.MatchString(rest) {
			return ""
		}
		return azurePlatformID(rest)
	}
	return ""
}

// awsNodeRegion returns the region of an EC2 node. An availability zone such
// as us-east-1a gives its region. A Local Zone or Wavelength Zone
// (us-west-2-lax-1a) does not, so the region label is used, and only if the
// zone belongs to it. Without a zone in the providerID, the region label
// must look like an AWS region.
func awsNodeRegion(zone string, labels map[string]string) string {
	if m := awsAZRegexp.FindStringSubmatch(zone); m != nil {
		return m[1]
	}
	label := firstLabel(labels, "topology.kubernetes.io/region", "failure-domain.beta.kubernetes.io/region")
	if !awsRegion.MatchString(label) {
		return ""
	}
	if zone != "" && !strings.HasPrefix(zone, label+"-") {
		return ""
	}
	return label
}

// clusterCloudPlatformID returns the platform ID the cloud provider's own
// scan gives the managed cluster, or "" when the cluster's identity is
// incomplete. AKS is not linked: its platform ID is the managed cluster's
// ARM ID, whose resource group the Kubernetes API and kubeconfig don't name.
func clusterCloudPlatformID(r *distro.Result) string {
	if r == nil {
		return ""
	}
	id := r.Identity
	if id.ClusterName == "" || id.Region == "" || id.Account == "" {
		return ""
	}
	switch r.Name {
	case distro.EKS:
		if !awsAccountID.MatchString(id.Account) {
			return ""
		}
		return awsObjectPlatformID("eks", id.Account, id.Region, "cluster", id.ClusterName)
	case distro.GKE:
		return gcpResourcePlatformID("gke", id.Account, id.Region, "cluster", id.ClusterName)
	}
	return ""
}

// awsAccountOf returns the AWS account the cluster runs in, "" when the
// cluster is not EKS or its account is unknown.
func awsAccountOf(r *distro.Result) string {
	if r == nil || distro.CloudOf(r.Name) != "aws" {
		return ""
	}
	return r.Identity.Account
}
