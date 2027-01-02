// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"regexp"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// nodeCloud is the cloud identity of a node, read from spec.providerID and the
// node's well-known labels. An empty string means the value is unknown.
type nodeCloud struct {
	provider     string
	account      string
	region       string
	zone         string
	instanceID   string
	instanceType string
	nodePool     string
}

// Node pool labels set by managed node pools and autoscalers, in order of
// precedence.
var nodePoolLabels = []string{
	"eks.amazonaws.com/nodegroup",
	"cloud.google.com/gke-nodepool",
	"kubernetes.azure.com/agentpool",
	"doks.digitalocean.com/node-pool",
	"karpenter.sh/nodepool",
}

var (
	// AWS availability zone such as us-east-1a or us-gov-west-1b. Local and
	// Wavelength zones (us-west-2-lax-1a) don't match: dropping the last
	// letter doesn't give their region.
	awsAZRegexp = regexp.MustCompile(`^([a-z]{2}(?:-[a-z]+)+-\d+)[a-z]$`)
	// GCE zone such as us-central1-a.
	gceZoneRegexp   = regexp.MustCompile(`^([a-z]+-[a-z]+\d+)-[a-z]$`)
	awsInstanceID   = regexp.MustCompile(`^i-[0-9a-f]+$`)
	azureVMResource = regexp.MustCompile(`(?i)^/subscriptions/([^/]+)/resourceGroups/[^/]+/providers/Microsoft\.Compute/(?:virtualMachines/[^/]+|virtualMachineScaleSets/[^/]+/virtualMachines/[^/]+)$`)
)

// parseNodeCloud derives a node's cloud identity. The providerID formats are
// the ones the respective cloud controller managers write:
//
//	aws:///<zone>/<instance-id>, aws:////<instance-id>
//	gce://<project>/<zone>/<instance-name>
//	azure:///subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.Compute/virtualMachines/<name>
//	azure:///subscriptions/<sub>/.../virtualMachineScaleSets/<vmss>/virtualMachines/<index>
//	oci://<ocid>, <ocid>
//	digitalocean://<droplet-id>
//	hcloud://<server-id>
//	linode://<linode-id>
//	vsphere://<vm-uuid>
//	openstack:///<server-id>, openstack://<region>/<server-id>
//	kind://<runtime>/<cluster>/<node>
//	k3s://<node>
//
// Region, zone and instance type come from the topology and instance-type
// labels first, the providerID fills in only what the labels leave out.
func parseNodeCloud(providerID string, labels map[string]string) nodeCloud {
	var c nodeCloud
	parseProviderID(providerID, &c)

	if v := firstLabel(labels, "topology.kubernetes.io/region", "failure-domain.beta.kubernetes.io/region"); v != "" {
		c.region = v
	}
	if v := firstLabel(labels, "topology.kubernetes.io/zone", "failure-domain.beta.kubernetes.io/zone"); v != "" {
		c.zone = v
	}
	c.instanceType = firstLabel(labels, "node.kubernetes.io/instance-type", "beta.kubernetes.io/instance-type")
	c.nodePool = firstLabel(labels, nodePoolLabels...)
	return c
}

// nodeInstancePlatformIDPrefix begins the platform id that names a node by
// the cloud instance it runs on.
const nodeInstancePlatformIDPrefix = "//platformid.api.mondoo.app/runtime/k8s/node-instance/"

// instancePlatformID names the node by its cloud instance, so the instance's
// own asset can refer to the node without knowing the cluster. It is not the
// instance's platform id: the node and the instance stay two assets. Empty
// when the instance is unknown or its id is not unique on its own.
func (c nodeCloud) instancePlatformID() string {
	if c.instanceID == "" {
		return ""
	}
	switch c.provider {
	case "aws":
		return nodeInstancePlatformIDPrefix + "aws/" + c.instanceID
	case "gcp":
		if c.account == "" || c.zone == "" {
			return ""
		}
		return nodeInstancePlatformIDPrefix + "gcp/" + c.account + "/" + c.zone + "/" + c.instanceID
	case "azure":
		// Azure resource ids compare without case. The id starts with "/";
		// the separator is written out so the result does not depend on it.
		return nodeInstancePlatformIDPrefix + "azure/" + strings.ToLower(strings.TrimPrefix(c.instanceID, "/"))
	}
	return ""
}

// nodeInstancePlatformID builds the node's instance platform id from the
// providerID alone. Labels are left out on purpose: a zone label can be
// edited on the node object, and an id must not follow it away from the
// instance the cloud controller manager recorded.
func nodeInstancePlatformID(providerID string) string {
	return parseNodeCloud(providerID, nil).instancePlatformID()
}

// nodeHost returns the identity of the instance the node runs on. Like
// nodeInstancePlatformID it follows the providerID: an edited zone label must
// not relate the node to an instance in another zone. The region label is used
// only where the providerID names no region, as in "aws:////i-0123".
func nodeHost(providerID string, labels map[string]string) nodeCloud {
	c := parseNodeCloud(providerID, nil)
	if c.region == "" {
		c.region = parseNodeCloud(providerID, labels).region
	}
	return c
}

func firstLabel(labels map[string]string, keys ...string) string {
	for _, k := range keys {
		if v := labels[k]; v != "" {
			return v
		}
	}
	return ""
}

func parseProviderID(providerID string, c *nodeCloud) {
	if strings.HasPrefix(providerID, "ocid1.") {
		c.provider = "oci"
		c.instanceID = providerID
		return
	}
	scheme, rest, ok := strings.Cut(providerID, "://")
	if !ok || rest == "" {
		return
	}

	switch scheme {
	case "aws":
		c.provider = "aws"
		// "/<zone>/<id>" or "//<id>"
		parts := strings.Split(rest, "/")
		if len(parts) != 3 || parts[0] != "" {
			return
		}
		if awsInstanceID.MatchString(parts[2]) {
			c.instanceID = parts[2]
		}
		if parts[1] != "" {
			c.zone = parts[1]
			if m := awsAZRegexp.FindStringSubmatch(parts[1]); m != nil {
				c.region = m[1]
			}
		}
	case "gce":
		c.provider = "gcp"
		parts := strings.Split(rest, "/")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return
		}
		c.account = parts[0]
		c.zone = parts[1]
		c.instanceID = parts[2]
		if m := gceZoneRegexp.FindStringSubmatch(parts[1]); m != nil {
			c.region = m[1]
		}
	case "azure":
		c.provider = "azure"
		if m := azureVMResource.FindStringSubmatch(rest); m != nil {
			c.account = m[1]
			c.instanceID = rest
		}
	case "oci":
		c.provider = "oci"
		if strings.HasPrefix(rest, "ocid1.") {
			c.instanceID = rest
		}
	case "digitalocean":
		c.provider = "digitalocean"
		c.instanceID = numericID(rest)
	case "hcloud":
		c.provider = "hetzner"
		c.instanceID = numericID(rest)
	case "linode":
		c.provider = "linode"
		c.instanceID = numericID(rest)
	case "vsphere":
		c.provider = "vsphere"
		if !strings.Contains(rest, "/") {
			c.instanceID = rest
		}
	case "openstack":
		c.provider = "openstack"
		region, id, ok := strings.Cut(rest, "/")
		if !ok || id == "" || strings.Contains(id, "/") {
			return
		}
		c.region = region
		c.instanceID = id
	case "kind":
		c.provider = "kind"
	case "k3s":
		c.provider = "k3s"
	}
}

func numericID(s string) string {
	if s == "" {
		return ""
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return ""
		}
	}
	return s
}

// cloud parses the node's cloud identity once and shares it across the
// fields that read it.
func (k *mqlK8sNode) cloud() nodeCloud {
	k.cloudOnce.Do(func() {
		k.cloudInfo = parseNodeCloud(k.obj.Spec.ProviderID, k.obj.GetLabels())
	})
	return k.cloudInfo
}

// nodeCloudValue returns v, or marks the field null when v is unknown.
func nodeCloudValue(field *plugin.TValue[string], v string) (string, error) {
	if v == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (k *mqlK8sNode) cloudProvider() (string, error) {
	return nodeCloudValue(&k.CloudProvider, k.cloud().provider)
}

func (k *mqlK8sNode) cloudAccount() (string, error) {
	return nodeCloudValue(&k.CloudAccount, k.cloud().account)
}

func (k *mqlK8sNode) region() (string, error) {
	return nodeCloudValue(&k.Region, k.cloud().region)
}

func (k *mqlK8sNode) zone() (string, error) {
	return nodeCloudValue(&k.Zone, k.cloud().zone)
}

func (k *mqlK8sNode) instanceId() (string, error) {
	return nodeCloudValue(&k.InstanceId, k.cloud().instanceID)
}

func (k *mqlK8sNode) instanceType() (string, error) {
	return nodeCloudValue(&k.InstanceType, k.cloud().instanceType)
}

func (k *mqlK8sNode) nodePool() (string, error) {
	return nodeCloudValue(&k.NodePool, k.cloud().nodePool)
}
