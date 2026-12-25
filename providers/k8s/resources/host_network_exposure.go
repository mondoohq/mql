// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	corev1 "k8s.io/api/core/v1"
)

// escapesNetworkPolicy reports whether the pod uses host networking, in which
// case Kubernetes NetworkPolicy (both ingress and egress) does not apply to its
// traffic. Such pods are a coverage gap for any default-deny posture.
func (k *mqlK8sPod) escapesNetworkPolicy() (bool, error) {
	spec, err := k.podSpecTyped()
	if err != nil {
		return false, err
	}
	return spec.HostNetwork, nil
}

// nodePublicAddressesByName maps each node name to its public external
// addresses, so a pod bound to a node can be classified as internet-reachable
// when that specific node has a public address. It is built once per scan and
// is the one source of public node addresses for every classifier, so the
// nodes an exposure reports are the ones its classification used.
//
// A node list that the API server refuses is no error here: the addresses are
// marked unknown, so an exposure that depends on them says so and the others
// keep their answer.
func (k *mqlK8s) nodePublicAddressesByName() (nodeAddresses, error) {
	return cachedIndex(k, "nodePublicAddressesByName", func() (nodeAddresses, error) {
		nodes := k.GetNodes()
		if nodes.Error != nil {
			if isListRefusal(nodes.Error) {
				return nodeAddresses{unknown: true}, nil
			}
			return nodeAddresses{}, nodes.Error
		}
		return nodeAddresses{
			byName:  indexNodePublicAddresses(nodes.Data),
			unknown: listWasRefused(k.MqlRuntime, "nodes"),
		}, nil
	})
}

// nodeAddresses holds the public addresses of the cluster's nodes.
type nodeAddresses struct {
	byName map[string][]string
	// unknown is set when the API server refused the node list, so that byName
	// is empty or incomplete.
	unknown bool
}

// listWasRefused reports whether the API server refused the cluster-wide list
// of a kind that reads as empty, which it does while structured errors are off.
func listWasRefused(rt *plugin.Runtime, kind string) bool {
	c, ok := rt.Connection.(shared.ListRefusalReporter)
	return ok && c.ListRefusal(kind) != nil
}

func indexNodePublicAddresses(nodes []any) map[string][]string {
	out := map[string][]string{}
	for _, item := range nodes {
		node, ok := item.(*mqlK8sNode)
		if !ok || node.obj == nil {
			continue
		}
		var addrs []string
		for _, addr := range node.obj.Status.Addresses {
			if (addr.Type == corev1.NodeExternalIP || addr.Type == corev1.NodeExternalDNS) && addressIsPublicNodeAddress(addr.Address) {
				addrs = append(addrs, addr.Address)
			}
		}
		if len(addrs) > 0 {
			out[node.obj.Name] = sortedUniqueStrings(addrs)
		}
	}
	return out
}

// hostExposurePorts collects the node-reachable ports of a pod: explicit
// hostPorts on any container, plus every containerPort when the pod runs on the
// host network (where the container port is reachable on the node directly). It
// returns the port dicts, the distinct protocols, and whether any explicit
// hostPort was found.
func hostExposurePorts(spec *corev1.PodSpec) ([]any, []string, bool) {
	ports := []any{}
	protocols := map[string]struct{}{}
	hasHostPort := false

	add := func(p corev1.ContainerPort) {
		host := p.HostPort
		if spec.HostNetwork && host == 0 {
			host = p.ContainerPort
		}
		if host == 0 {
			return
		}
		if p.HostPort != 0 {
			hasHostPort = true
		}
		proto := string(p.Protocol)
		if proto == "" {
			proto = string(corev1.ProtocolTCP)
		}
		ports = append(ports, map[string]any{
			"name":          p.Name,
			"port":          int64(host),
			"containerPort": int64(p.ContainerPort),
			"hostPort":      int64(p.HostPort),
			"protocol":      proto,
			"hostIP":        p.HostIP,
		})
		protocols[proto] = struct{}{}
	}

	for i := range spec.Containers {
		for _, p := range spec.Containers[i].Ports {
			add(p)
		}
	}
	for i := range spec.InitContainers {
		for _, p := range spec.InitContainers[i].Ports {
			add(p)
		}
	}

	protoList := make([]string, 0, len(protocols))
	for p := range protocols {
		protoList = append(protoList, p)
	}
	return ports, sortedUniqueStrings(protoList), hasHostPort
}

// loopbackHostPortAddresses returns the hostIPs of a pod whose only hostPorts
// are bound to a loopback address, which nothing outside the node reaches
// whatever addresses the node has. It returns nil when the pod runs on the host
// network or any hostPort is bound to another address.
func loopbackHostPortAddresses(spec *corev1.PodSpec) []string {
	if spec.HostNetwork {
		return nil
	}
	var out []string
	for _, containers := range [][]corev1.Container{spec.Containers, spec.InitContainers} {
		for _, c := range containers {
			for _, p := range c.Ports {
				if p.HostPort == 0 {
					continue
				}
				addr, err := netip.ParseAddr(p.HostIP)
				if err != nil || !addr.IsLoopback() {
					return nil
				}
				out = append(out, p.HostIP)
			}
		}
	}
	return sortedUniqueStrings(out)
}

// podHostExposureArgs builds a network exposure for a pod that binds directly to
// the node network, the ingress vector that bypasses Services, Ingresses, and
// Gateways. A pod is host-exposed when it runs on the host network or declares
// any hostPort. Reachability mirrors the NodePort model: the pod is
// internet-exposed when the node it runs on has a public address.
// Without the node list, that is unknown.
func podHostExposureArgs(pod *corev1.Pod, nodes nodeAddresses) []map[string]*llx.RawData {
	if pod == nil {
		return nil
	}
	spec := &pod.Spec
	ports, protocols, hasHostPort := hostExposurePorts(spec)
	if !spec.HostNetwork && !hasHostPort {
		return nil
	}

	mechanism := "hostPort"
	if spec.HostNetwork {
		mechanism = "hostNetwork"
	}

	pubAddrs := nodes.byName[spec.NodeName]
	loopback := loopbackHostPortAddresses(spec)
	internetExposed := len(pubAddrs) > 0 && len(loopback) == 0

	var addresses []string
	var classifications []string
	exposureReason := ""
	exposureUnknown := false
	confidence := "high"
	switch {
	case len(loopback) > 0:
		exposureReason = mechanism + "Loopback"
		addresses = loopback
		classifications = classifyAddresses(addresses)
	case internetExposed:
		addresses = pubAddrs
		exposureReason = mechanism + "PublicNode"
		classifications = classifyAddresses(addresses)
	case spec.NodeName == "":
		// Unscheduled pod: the config is exposure-capable but the node, and so
		// its addresses, are not yet known. Classifying an empty address set as
		// "internalOnly" would be misleading, so report it as unknown.
		exposureReason = mechanism + "NodeUnknown"
		confidence = "medium"
		classifications = []string{"unknown"}
	case nodes.unknown:
		exposureUnknown = true
		exposureReason = mechanism + "NodesUnknown"
		confidence = "low"
		if pod.Status.HostIP != "" {
			addresses = []string{pod.Status.HostIP}
		}
		classifications = append(classifyAddresses(addresses), "unknown")
	default:
		exposureReason = mechanism + "PrivateNode"
		if pod.Status.HostIP != "" {
			addresses = []string{pod.Status.HostIP}
		}
		classifications = classifyAddresses(addresses)
	}

	in := networkExposureInput{
		id:                     fmt.Sprintf("pod:%s:%s", pod.Namespace, pod.Name),
		sourceKind:             "Pod",
		sourceRef:              networkSourceRef("Pod", pod.Namespace, pod.Name),
		namespace:              pod.Namespace,
		name:                   pod.Name,
		addresses:              sortedUniqueStrings(addresses),
		ports:                  ports,
		protocols:              protocols,
		internetExposed:        internetExposed,
		exposureUnknown:        exposureUnknown,
		exposureReason:         exposureReason,
		networkClassifications: classifications,
		confidence:             confidence,
	}
	return []map[string]*llx.RawData{networkExposureArgs(networkExposureInputWithMetadata(pod, in))}
}

// exposureNodeSource says which nodes publish an exposure, read from the
// classification that produced it.
type exposureNodeSource int

const (
	// exposureNodesNone: the exposure is not published on node addresses.
	exposureNodesNone exposureNodeSource = iota
	// exposureNodesPublic: a Service reachable through the NodePorts of every
	// node with a public address.
	exposureNodesPublic
	// exposureNodesPod: a hostNetwork or hostPort pod, published on the node
	// it runs on.
	exposureNodesPod
)

func exposureNodeSourceFor(sourceKind, exposureReason string) exposureNodeSource {
	switch sourceKind {
	case "Service":
		// The only Service reasons that come from node addresses. Both the
		// NodePort and the LoadBalancer path report it.
		if exposureReason == "nodePortPublicNode" {
			return exposureNodesPublic
		}
	case "Pod":
		// hostNetworkPublicNode, hostPortPublicNode and their PrivateNode
		// forms name a scheduled pod. NodeUnknown is an unscheduled one.
		// hostPortLoopback is either.
		if exposureReason == "hostPortLoopback" || strings.HasSuffix(exposureReason, "PublicNode") || strings.HasSuffix(exposureReason, "PrivateNode") {
			return exposureNodesPod
		}
	}
	return exposureNodesNone
}

// exposureNodeNames returns the sorted names of the nodes whose addresses
// publish the exposure.
func (k *mqlK8s) exposureNodeNames(e *mqlK8sNetworkExposure) ([]string, error) {
	switch exposureNodeSourceFor(e.SourceKind.Data, e.ExposureReason.Data) {
	case exposureNodesPublic:
		nodes, err := k.nodePublicAddressesByName()
		if err != nil {
			return nil, err
		}
		names := make([]string, 0, len(nodes.byName))
		for name := range nodes.byName {
			names = append(names, name)
		}
		slices.Sort(names)
		return names, nil
	case exposureNodesPod:
		byKey, err := k.podNodeNamesByKey()
		if err != nil {
			return nil, err
		}
		if name := byKey[e.Namespace.Data+"/"+e.Name.Data+idSuffix(e.MqlID())]; name != "" {
			return []string{name}, nil
		}
	}
	return nil, nil
}

// podNodeNamesByKey maps namespace/name of every scheduled pod, with the pod's
// idSuffix, to the node it runs on.
func (k *mqlK8s) podNodeNamesByKey() (map[string]string, error) {
	return cachedIndex(k, "podNodeNamesByKey", func() (map[string]string, error) {
		pods := k.GetPods()
		if pods.Error != nil {
			return nil, pods.Error
		}
		out := map[string]string{}
		for _, item := range pods.Data {
			p, ok := item.(*mqlK8sPod)
			if !ok {
				continue
			}
			nodeName := p.GetNodeName()
			if nodeName.Error != nil {
				return nil, nodeName.Error
			}
			if nodeName.Data != "" {
				out[p.Namespace.Data+"/"+p.Name.Data+idSuffix(p.MqlID())] = nodeName.Data
			}
		}
		return out, nil
	})
}

// nodesNamed returns the cluster's nodes with the given names, in the order
// given. A name the node list no longer has is skipped.
func (k *mqlK8s) nodesNamed(names []string) ([]any, error) {
	out := []any{}
	if len(names) == 0 {
		return out, nil
	}
	byName, err := cachedIndex(k, "nodeResourcesByName", func() (map[string]any, error) {
		nodes := k.GetNodes()
		if nodes.Error != nil {
			return nil, nodes.Error
		}
		idx := make(map[string]any, len(nodes.Data))
		for _, item := range nodes.Data {
			if n, ok := item.(*mqlK8sNode); ok {
				idx[n.Name.Data] = n
			}
		}
		return idx, nil
	})
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if n, ok := byName[name]; ok {
			out = append(out, n)
		}
	}
	return out, nil
}

// nodes returns the nodes whose addresses publish the exposure.
func (k *mqlK8sNetworkExposure) nodes() ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(k.ExposureReason.Data, "NodesUnknown") {
		// The node list could not be read, which is not "no nodes".
		if nodes := cluster.GetNodes(); nodes.Error != nil {
			return nil, nodes.Error
		}
		k.Nodes.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	names, err := cluster.exposureNodeNames(k)
	if err != nil {
		return nil, err
	}
	return cluster.nodesNamed(names)
}

// exposures returns the network exposures published on the node's addresses.
func (k *mqlK8sNode) exposures() ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	index, err := cluster.networkExposuresByNodeName()
	if err != nil {
		return nil, err
	}
	if exposures := index[k.Name.Data]; exposures != nil {
		return exposures, nil
	}
	return []any{}, nil
}

// networkExposuresByNodeName indexes the cluster's network exposures by the
// nodes that publish them, in one pass over the exposure list.
func (k *mqlK8s) networkExposuresByNodeName() (map[string][]any, error) {
	return cachedIndex(k, "networkExposuresByNodeName", func() (map[string][]any, error) {
		exposures := k.GetNetworkExposures()
		if exposures.Error != nil {
			return nil, exposures.Error
		}
		out := map[string][]any{}
		for _, item := range exposures.Data {
			e, ok := item.(*mqlK8sNetworkExposure)
			if !ok {
				continue
			}
			names, err := k.exposureNodeNames(e)
			if err != nil {
				return nil, err
			}
			for _, name := range names {
				out[name] = append(out[name], e)
			}
		}
		return out, nil
	})
}
