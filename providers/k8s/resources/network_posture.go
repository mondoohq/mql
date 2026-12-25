// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/netx"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	"sigs.k8s.io/yaml"
)

var nonPublicAddressPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

var optionalNetworkPolicyCoverageKinds = []string{
	"adminnetworkpolicies.v1alpha1.policy.networking.k8s.io",
	"baselineadminnetworkpolicies.v1alpha1.policy.networking.k8s.io",
	"multi-networkpolicies.v1beta1.k8s.cni.cncf.io",
	"multi-networkpolicies.v1beta2.k8s.cni.cncf.io",
	"multinetworkpolicies.v1beta1.k8s.cni.cncf.io",
	"multinetworkpolicies.v1beta2.k8s.cni.cncf.io",
	"networkpolicies.v1.crd.projectcalico.org",
	"globalnetworkpolicies.v1.crd.projectcalico.org",
	"ciliumnetworkpolicies.v2.cilium.io",
	"ciliumclusterwidenetworkpolicies.v2.cilium.io",
}

// optionalEgressNatKinds are the kinds egressNats reads. Calico serves IPPool
// as crd.projectcalico.org/v1 (its CRD storage) and, with the Calico API server
// or Calico's projectcalico.org CRDs, as projectcalico.org/v3; the two can list
// the same pools.
var optionalEgressNatKinds = []string{
	"egresses.v2.coil.cybozu.com",
	"ippools.v1.crd.projectcalico.org",
	"ippools.v3.projectcalico.org",
}

var optionalGatewayRouteExposureKinds = []string{
	"httproutes.v1.gateway.networking.k8s.io",
	"httproutes.v1beta1.gateway.networking.k8s.io",
	"grpcroutes.v1.gateway.networking.k8s.io",
	"grpcroutes.v1beta1.gateway.networking.k8s.io",
	"grpcroutes.v1alpha2.gateway.networking.k8s.io",
	"tlsroutes.v1.gateway.networking.k8s.io",
	"tlsroutes.v1beta1.gateway.networking.k8s.io",
	"tlsroutes.v1alpha2.gateway.networking.k8s.io",
	"tcproutes.v1.gateway.networking.k8s.io",
	"tcproutes.v1beta1.gateway.networking.k8s.io",
	"tcproutes.v1alpha2.gateway.networking.k8s.io",
	"udproutes.v1.gateway.networking.k8s.io",
	"udproutes.v1beta1.gateway.networking.k8s.io",
	"udproutes.v1alpha2.gateway.networking.k8s.io",
}

var optionalGatewayExposureKinds = []string{
	"gateways.v1.gateway.networking.k8s.io",
	"gateways.v1beta1.gateway.networking.k8s.io",
}

var optionalHBNNetworkExposureKinds = []string{
	"inbounds.v1alpha1.network.t-caas.telekom.com",
	"inbounds.v1alpha1.networking.t-caas.telekom.com",
	"inbounds.v1alpha1.hbn.t-caas.telekom.com",
	"inbounds.v1alpha1.network-connector.sylvaproject.org",
}

var optionalHBNStableEgressKinds = []string{
	"vrfs.v1alpha1.network.t-caas.telekom.com",
	"networks.v1alpha1.network.t-caas.telekom.com",
	"destinations.v1alpha1.network.t-caas.telekom.com",
	"outbounds.v1alpha1.network.t-caas.telekom.com",
	"layer2attachments.v1alpha1.network.t-caas.telekom.com",
	"podnetworks.v1alpha1.network.t-caas.telekom.com",
	"collectors.v1alpha1.network.t-caas.telekom.com",
	"trafficmirrors.v1alpha1.network.t-caas.telekom.com",
	"networkconnectors.v1alpha1.network-connector.sylvaproject.org",
	"networkconnectorconfigs.v1alpha1.network-connector.sylvaproject.org",
}

func (k *mqlK8s) networkExposures() ([]any, error) {
	settings := networkInventorySettingsFromRuntime(k.MqlRuntime)
	out := []any{}
	gatewayContexts := map[string]networkExposureContext{}
	seenGateways := map[string]struct{}{}

	services := k.GetServices()
	if services.Error != nil {
		return nil, services.Error
	}
	nodeAddresses, nodesUnknown := k.publicNodeAddresses()
	for _, item := range services.Data {
		svc, ok := item.(*mqlK8sService)
		if !ok {
			continue
		}
		exposures, err := svc.networkExposuresWithNodeAddresses(nodeAddresses, nodesUnknown)
		if err != nil {
			return nil, err
		}
		out = append(out, exposures...)
	}

	ingresses := k.GetIngresses()
	if ingresses.Error != nil {
		return nil, ingresses.Error
	}
	for _, item := range ingresses.Data {
		ing, ok := item.(*mqlK8sIngress)
		if !ok {
			continue
		}
		exposures, err := ing.networkExposures()
		if err != nil {
			return nil, err
		}
		out = append(out, exposures...)
	}

	// Gateway API is optional; keep the normalized view available in clusters
	// that do not have the Gateway API CRDs installed.
	gateways := k.GetGateways()
	if gateways.Error == nil {
		for _, item := range gateways.Data {
			gw, ok := item.(*mqlK8sGateway)
			if !ok {
				continue
			}
			exposures, err := gw.networkExposures()
			if err != nil {
				return nil, err
			}
			out = append(out, exposures...)
			if gw.obj != nil {
				ref := networkSourceRef("Gateway", gw.obj.Namespace, gw.obj.Name)
				gatewayContexts[ref] = gatewayNetworkExposureContext(gw.obj)
				seenGateways[ref+manifestIDSuffix(k.MqlRuntime, gw.obj)] = struct{}{}
			}
		}
	}
	gatewayObjects, err := optionalK8sResources(k.MqlRuntime, optionalGatewayExposureKinds...)
	if err != nil {
		return nil, err
	}
	for _, object := range gatewayObjects {
		gw := gatewayFromUnstructured(asUnstructured(object))
		if gw == nil {
			continue
		}
		ref := networkSourceRef("Gateway", gw.Namespace, gw.Name)
		key := ref + manifestIDSuffix(k.MqlRuntime, object)
		if _, ok := seenGateways[key]; ok {
			continue
		}
		seenGateways[key] = struct{}{}
		if _, ok := gatewayContexts[ref]; !ok {
			gatewayContexts[ref] = gatewayNetworkExposureContext(gw)
		}
		exposures, err := createNetworkExposures(k.MqlRuntime, object, gatewayNetworkExposureArgs(gw))
		if err != nil {
			return nil, err
		}
		out = append(out, exposures...)
	}

	routeObjects, err := optionalK8sResources(k.MqlRuntime, optionalGatewayRouteExposureKinds...)
	if err != nil {
		return nil, err
	}
	for _, object := range routeObjects {
		u := asUnstructured(object)
		if u == nil {
			continue
		}
		exposures, err := createNetworkExposures(k.MqlRuntime, object, gatewayRouteNetworkExposureArgs(u, gatewayContexts))
		if err != nil {
			return nil, err
		}
		out = append(out, exposures...)
	}

	// Pods that bind directly to the node network (hostNetwork or hostPort)
	// are an ingress vector that bypasses Services, Ingresses, and Gateways.
	nodeAddrs, err := k.nodePublicAddressesByName()
	if err != nil {
		return nil, err
	}
	pods := k.GetPods()
	if pods.Error != nil {
		return nil, pods.Error
	}
	for _, item := range pods.Data {
		pod, ok := item.(*mqlK8sPod)
		if !ok {
			continue
		}
		p, err := pod.getPod()
		if err != nil {
			return nil, err
		}
		exposures, err := createNetworkExposures(k.MqlRuntime, p, podHostExposureArgs(p, nodeAddrs))
		if err != nil {
			return nil, err
		}
		out = append(out, exposures...)
	}

	if hbnKinds := enabledHBNOptionalKinds(settings, optionalHBNNetworkExposureKinds); len(hbnKinds) > 0 {
		hbnObjects, err := optionalK8sResources(k.MqlRuntime, hbnKinds...)
		if err != nil {
			return nil, err
		}
		for _, object := range hbnObjects {
			u := asUnstructured(object)
			if u == nil {
				continue
			}
			exposures, err := createNetworkExposures(k.MqlRuntime, object, hbnNetworkExposureArgs(u))
			if err != nil {
				return nil, err
			}
			out = append(out, exposures...)
		}
	}

	return out, nil
}

func (k *mqlK8s) egressRoutes() ([]any, error) {
	settings := networkInventorySettingsFromRuntime(k.MqlRuntime)
	egressKinds := []string{
		"egresses.v2.coil.cybozu.com",
	}
	if settings.hbnEnabled && settings.hbnIncludeLegacyResources {
		egressKinds = append(egressKinds,
			"vrfrouteconfigurations.v1alpha1.network.t-caas.telekom.com",
			"bgppeerings.v1alpha1.network.t-caas.telekom.com",
			"nodenetworkconfigs.v1alpha1.network.t-caas.telekom.com",
			"networkconfigrevisions.v1alpha1.network.t-caas.telekom.com",
		)
	}
	objects, err := optionalK8sResources(k.MqlRuntime, egressKinds...)
	if err != nil {
		return nil, err
	}

	inputs := []egressRouteInput{}
	for _, object := range objects {
		u := asUnstructured(object)
		if u == nil {
			continue
		}
		inputs = append(inputs, egressRouteInputsFromUnstructured(u, settings)...)
	}

	if hbnKinds := enabledHBNOptionalKinds(settings, optionalHBNStableEgressKinds); len(hbnKinds) > 0 {
		stableObjects, err := optionalK8sResources(k.MqlRuntime, hbnKinds...)
		if err != nil {
			return nil, err
		}
		for _, object := range stableObjects {
			u := asUnstructured(object)
			if u == nil {
				continue
			}
			inputs = append(inputs, hbnStableEgressRouteInputs(u, settings)...)
		}
	}

	out := make([]any, 0, len(inputs))
	for _, input := range inputs {
		route, err := CreateResource(k.MqlRuntime, "k8s.egressRoute", egressRouteArgs(input))
		if err != nil {
			return nil, err
		}
		out = append(out, route)
	}
	return out, nil
}

func (k *mqlK8s) egressNats() ([]any, error) {
	settings := networkInventorySettingsFromRuntime(k.MqlRuntime)
	objects, err := optionalK8sResources(k.MqlRuntime, optionalEgressNatKinds...)
	if err != nil {
		return nil, err
	}

	inputs := []egressNatInput{}
	for _, object := range objects {
		u := asUnstructured(object)
		if u == nil {
			continue
		}
		inputs = append(inputs, egressNatInputsFromUnstructured(u, settings)...)
	}
	inputs = uniqueEgressNatInputs(inputs)

	if hbnKinds := enabledHBNOptionalKinds(settings, optionalHBNStableEgressKinds); len(hbnKinds) > 0 {
		stableObjects, err := optionalK8sResources(k.MqlRuntime, hbnKinds...)
		if err != nil {
			return nil, err
		}
		for _, object := range stableObjects {
			u := asUnstructured(object)
			if u == nil {
				continue
			}
			inputs = append(inputs, hbnStableEgressNatInputs(u, settings)...)
		}
	}

	out := make([]any, 0, len(inputs))
	for _, input := range inputs {
		nat, err := CreateResource(k.MqlRuntime, "k8s.egressNat", egressNatArgs(input))
		if err != nil {
			return nil, err
		}
		out = append(out, nat)
	}
	return out, nil
}

func (k *mqlK8s) networkPolicyCoverages() ([]any, error) {
	settings := networkInventorySettingsFromRuntime(k.MqlRuntime)
	policies := k.GetNetworkPolicies()
	if policies.Error != nil {
		return nil, policies.Error
	}

	out := make([]any, 0, len(policies.Data))
	nativeCoverageArgs, err := networkPolicyCoverageArgsFromPolicies(policies.Data)
	if err != nil {
		return nil, err
	}
	for _, args := range nativeCoverageArgs {
		coverage, err := CreateResource(k.MqlRuntime, "k8s.networkPolicyCoverage", args)
		if err != nil {
			return nil, err
		}
		out = append(out, coverage)
	}

	objects, err := optionalK8sResources(k.MqlRuntime, enabledNetworkPolicyCoverageKinds(settings)...)
	if err != nil {
		return nil, err
	}
	optionalCoverageArgs := []map[string]*llx.RawData{}
	for _, object := range objects {
		u := asUnstructured(object)
		if u == nil {
			continue
		}
		for _, args := range networkPolicyCoverageArgsFromUnstructured(u) {
			qualifyManifestID(k.MqlRuntime, object, args)
			optionalCoverageArgs = append(optionalCoverageArgs, args)
			coverage, err := CreateResource(k.MqlRuntime, "k8s.networkPolicyCoverage", args)
			if err != nil {
				return nil, err
			}
			out = append(out, coverage)
		}
	}
	pods := k.GetPods()
	if pods.Error != nil {
		return nil, pods.Error
	}
	for _, args := range secondaryInterfaceCoverageArgsFromPods(pods.Data, optionalCoverageArgs) {
		coverage, err := CreateResource(k.MqlRuntime, "k8s.networkPolicyCoverage", args)
		if err != nil {
			return nil, err
		}
		out = append(out, coverage)
	}
	namespaceLabels := namespaceLabelsByName(k.GetNamespaces().Data)
	serviceAccountLabels := map[string]map[string]string{}
	if serviceAccounts := k.GetServiceaccounts(); serviceAccounts.Error == nil {
		serviceAccountLabels = serviceAccountLabelsByPodKey(serviceAccounts.Data)
	}
	for _, args := range primaryInterfaceCoverageArgsFromPods(pods.Data, append(nativeCoverageArgs, optionalCoverageArgs...), namespaceLabels, serviceAccountLabels) {
		coverage, err := CreateResource(k.MqlRuntime, "k8s.networkPolicyCoverage", args)
		if err != nil {
			return nil, err
		}
		out = append(out, coverage)
	}
	return out, nil
}

func (k *mqlK8sNamespace) networkExposures() ([]any, error) {
	return filterNetworkObjectsByNamespace(k.MqlRuntime, k.Name.Data, func(c *mqlK8s) *plugin.TValue[[]any] {
		return c.GetNetworkExposures()
	})
}

func (k *mqlK8sNamespace) networkPolicyCoverages() ([]any, error) {
	return filterNetworkObjectsByNamespace(k.MqlRuntime, k.Name.Data, func(c *mqlK8s) *plugin.TValue[[]any] {
		return c.GetNetworkPolicyCoverages()
	})
}

func (k *mqlK8sService) networkExposures() ([]any, error) {
	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	nodeAddresses, nodesUnknown := o.(*mqlK8s).publicNodeAddresses()
	return k.networkExposuresWithNodeAddresses(nodeAddresses, nodesUnknown)
}

func (k *mqlK8sService) networkExposuresWithNodeAddresses(publicNodeAddresses []string, nodesUnknown bool) ([]any, error) {
	svc, err := k.getService()
	if err != nil {
		return nil, err
	}

	args := serviceNetworkExposureArgs(svc, publicNodeAddresses, nodesUnknown)
	return createNetworkExposures(k.MqlRuntime, svc, args)
}

func (k *mqlK8sIngress) networkExposures() ([]any, error) {
	ing, err := k.getIngress()
	if err != nil {
		return nil, err
	}

	args := ingressNetworkExposureArgs(ing)
	return createNetworkExposures(k.MqlRuntime, k.obj, args)
}

func (k *mqlK8sGateway) networkExposures() ([]any, error) {
	args := gatewayNetworkExposureArgs(k.obj)
	return createNetworkExposures(k.MqlRuntime, k.obj, args)
}

func (k *mqlK8sNetworkpolicy) coverage() (*mqlK8sNetworkPolicyCoverage, error) {
	args, err := networkPolicyCoverageArgs(k.obj)
	if err != nil {
		return nil, err
	}
	qualifyManifestID(k.MqlRuntime, k.obj, args)
	coverage, err := CreateResource(k.MqlRuntime, "k8s.networkPolicyCoverage", args)
	if err != nil {
		return nil, err
	}
	return coverage.(*mqlK8sNetworkPolicyCoverage), nil
}

// primaryInterfaceCoverageID is the __id of a pod's primary-interface coverage.
func primaryInterfaceCoverageID(namespace, name string) string {
	return fmt.Sprintf("primary-interface:%s:%s", namespace, name)
}

// parseNamespacedSourceRef splits a networkSourceRef of the given kind in
// kind:namespace:name form. Kubernetes names never contain a colon.
func parseNamespacedSourceRef(ref, kind string) (string, string, bool) {
	parts := strings.Split(ref, ":")
	if len(parts) != 3 || parts[0] != kind || parts[1] == "" || parts[2] == "" {
		return "", "", false
	}
	return parts[1], parts[2], true
}

// networkPolicyCoverage returns the coverage of the pod's primary interface,
// read from an index over the cluster's coverage list.
func (k *mqlK8sPod) networkPolicyCoverage() (*mqlK8sNetworkPolicyCoverage, error) {
	root, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(root, "network policy coverages by id", func() (map[string]*mqlK8sNetworkPolicyCoverage, error) {
		coverages := root.GetNetworkPolicyCoverages()
		if coverages.Error != nil {
			return nil, coverages.Error
		}
		out := make(map[string]*mqlK8sNetworkPolicyCoverage, len(coverages.Data))
		for _, item := range coverages.Data {
			if c, ok := item.(*mqlK8sNetworkPolicyCoverage); ok {
				out[c.__id] = c
			}
		}
		return out, nil
	})
	if err != nil {
		return nil, err
	}
	if c, ok := idx[primaryInterfaceCoverageID(k.Namespace.Data, k.Name.Data)+idSuffix(k.MqlID())]; ok {
		return c, nil
	}
	k.NetworkPolicyCoverage.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// pod resolves workloadRef against the cluster's pod list.
func (k *mqlK8sNetworkPolicyCoverage) pod() (*mqlK8sPod, error) {
	namespace, name, ok := parseNamespacedSourceRef(k.WorkloadRef.Data, "Pod")
	if !ok {
		k.Pod.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := podsByNamespacedName(root)
	if err != nil {
		return nil, err
	}
	pods := itemsNamed(idx[namespacedNameKey(namespace, name)], func(*mqlK8sPod) bool { return true })
	pod, ok := derivedFrom(k.MqlID(), pods)
	if !ok {
		k.Pod.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return pod, nil
}

// networkPolicies resolves nativeNetworkPolicies against the cluster's
// NetworkPolicy list. A reference with no matching policy is omitted. One that
// several policies of a manifest folder match returns all of them, except for
// the coverage of one policy, which returns that policy.
func (k *mqlK8sNetworkPolicyCoverage) networkPolicies() ([]any, error) {
	out := []any{}
	if len(k.NativeNetworkPolicies.Data) == 0 {
		return out, nil
	}
	root, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(root, "network policies by name", func() (map[string][]any, error) {
		policies := root.GetNetworkPolicies()
		if policies.Error != nil {
			return nil, policies.Error
		}
		return groupBy(policies.Data, func(np *mqlK8sNetworkpolicy) []string {
			return []string{namespacedNameKey(np.Namespace.Data, np.Name.Data)}
		}), nil
	})
	if err != nil {
		return nil, err
	}
	for _, raw := range k.NativeNetworkPolicies.Data {
		ref, _ := raw.(string)
		namespace, name, ok := parseNamespacedSourceRef(ref, "NetworkPolicy")
		if !ok {
			continue
		}
		items := idx[namespacedNameKey(namespace, name)]
		own := fmt.Sprintf("networkpolicy:%s:%s", namespace, name) + idSuffix(k.MqlID())
		if own == k.MqlID() {
			if policy, ok := derivedFrom(own, itemsNamed(items, func(*mqlK8sNetworkpolicy) bool { return true })); ok {
				out = append(out, policy)
			}
			continue
		}
		out = append(out, items...)
	}
	return out, nil
}

// These synthetic resources have no public id field; their deterministic
// identity is the __id set at construction. The generated __id fallback still
// references id(), so keep a trivial accessor returning the internal id.
func (k *mqlK8sNetworkExposure) id() (string, error)       { return k.__id, nil }
func (k *mqlK8sEgressRoute) id() (string, error)           { return k.__id, nil }
func (k *mqlK8sEgressNat) id() (string, error)             { return k.__id, nil }
func (k *mqlK8sNetworkPolicyCoverage) id() (string, error) { return k.__id, nil }

// publicNodeAddresses is every public node address in the cluster, the set the
// NodePort classification publishes a Service on. It also reports whether the
// nodes could not be read, in which case the set may be incomplete.
func (k *mqlK8s) publicNodeAddresses() ([]string, bool) {
	nodes, err := k.nodePublicAddressesByName()
	if err != nil {
		log.Debug().Err(err).Msg("could not read nodes to classify node ports")
		return nil, true
	}
	addresses := []string{}
	for _, addrs := range nodes.byName {
		addresses = append(addresses, addrs...)
	}
	return sortedUniqueStrings(addresses), nodes.unknown
}

func addressIsPublicNodeAddress(address string) bool {
	switch classifyAddress(address) {
	case "internet", "hostname":
		return true
	default:
		return false
	}
}

// serviceNetworkExposureArgs classifies how a Service is reached.
// publicNodeAddresses are the public addresses of the nodes that were read, and
// nodesUnknown says that there may be nodes that could not be read. A Service
// whose NodePorts are its only possible path from the Internet is then neither
// exposed nor not exposed.
func serviceNetworkExposureArgs(svc *corev1.Service, publicNodeAddresses []string, nodesUnknown bool) []map[string]*llx.RawData {
	if svc == nil {
		return nil
	}

	sourceRef := networkSourceRef("Service", svc.Namespace, svc.Name)
	addresses := serviceExposureAddresses(svc)
	ports := servicePortDicts(svc.Spec.Ports)
	protocols := serviceProtocols(svc.Spec.Ports)
	classifications := classifyAddresses(addresses)
	internetExposed := contains(classifications, "internet") || contains(classifications, "hostname")
	exposureUnknown := false
	exposureReason := "internalOnly"
	confidence := "high"

	switch svc.Spec.Type {
	case corev1.ServiceTypeLoadBalancer:
		// The load balancer and spec.externalIPs are separate paths. kube-proxy
		// serves an externalIP on every node whatever the load balancer's scheme
		// and loadBalancerSourceRanges are, so the externalIPs are classified
		// after those checks instead of being merged into the load balancer's
		// addresses.
		lbAddresses := serviceLoadBalancerAddresses(svc)
		lbClassifications := classifyAddresses(lbAddresses)
		internetExposed = contains(lbClassifications, "internet") || contains(lbClassifications, "hostname")
		sourceRangeClassifications := classifyCIDRs(svc.Spec.LoadBalancerSourceRanges)
		if len(lbAddresses) == 0 {
			internetExposed = false
			exposureReason = "loadBalancerPending"
			confidence = "low"
		} else if internetExposed && hasInternalLoadBalancerAnnotation(svc.Annotations) && !serviceStatusHasUnambiguousPublicAddress(svc) {
			// The annotation is a request and the published address is the result.
			// It settles reachability only while the address cannot tell for
			// itself: an internal AWS NLB's DNS name looks exactly like an
			// internet-facing one. A public IP or an AWS Classic or Application
			// Load Balancer name without the internal- prefix shows the
			// controller ignored the annotation, so those fall through.
			internetExposed = false
			exposureReason = "internalLoadBalancerScheme"
		} else if internetExposed && len(svc.Spec.LoadBalancerSourceRanges) > 0 && !contains(sourceRangeClassifications, "publicSourceRange") {
			internetExposed = false
			exposureReason = "restrictedLoadBalancerSourceRange"
		} else if internetExposed {
			exposureReason = "publicLoadBalancerAddress"
		} else {
			exposureReason = "privateLoadBalancerAddress"
		}
		if !internetExposed && contains(classifyAddresses(svc.Spec.ExternalIPs), "internet") {
			internetExposed = true
			exposureReason = "externalIP"
			confidence = "medium"
		}
		classifications = append(classifications, sourceRangeClassifications...)
		// A LoadBalancer Service also opens its NodePorts on every node, and
		// neither the load balancer's scheme nor loadBalancerSourceRanges
		// restrict that path. On a node with a public address, they are
		// reachable from the Internet whatever the load balancer is.
		if !internetExposed && len(publicNodeAddresses) > 0 && serviceAllocatesNodePorts(svc) {
			addresses = sortedUniqueStrings(append(addresses, publicNodeAddresses...))
			classifications = append(classifications, classifyAddresses(publicNodeAddresses)...)
			internetExposed = true
			exposureReason = "nodePortPublicNode"
			confidence = "high"
		} else if !internetExposed && nodesUnknown && serviceAllocatesNodePorts(svc) {
			// Without node ports the nodes' addresses do not matter.
			exposureUnknown = true
			exposureReason = "nodePortNodesUnknown"
			classifications = append(classifications, "unknown")
			confidence = "low"
		}
	case corev1.ServiceTypeNodePort:
		addresses = sortedUniqueStrings(append(addresses, publicNodeAddresses...))
		classifications = classifyAddresses(addresses)
		internetExposed = len(publicNodeAddresses) > 0 || contains(classifications, "internet") || contains(classifications, "hostname")
		if len(publicNodeAddresses) > 0 {
			exposureReason = "nodePortPublicNode"
		} else if internetExposed {
			exposureReason = "nodePortPublicExternalIP"
		} else if nodesUnknown {
			exposureUnknown = true
			exposureReason = "nodePortNodesUnknown"
			classifications = append(classifications, "unknown")
			confidence = "low"
		} else {
			exposureReason = "nodePortNoPublicNodeObserved"
			confidence = "medium"
		}
	case corev1.ServiceTypeExternalName:
		addresses = sortedUniqueStrings(append(addresses, svc.Spec.ExternalName))
		classifications = classifyAddresses(addresses)
		internetExposed = false
		exposureReason = "externalName"
		confidence = "low"
	case corev1.ServiceTypeClusterIP, "":
		// A Service that names no type is a ClusterIP Service. The API server
		// fills in the default, a manifest does not.
		if len(addresses) == 0 {
			return nil
		}
		if internetExposed {
			exposureReason = "externalIP"
			confidence = "medium"
		}
	default:
		if len(addresses) == 0 {
			return nil
		}
		exposureReason = "unknown"
		confidence = "low"
	}

	return []map[string]*llx.RawData{networkExposureArgs(networkExposureInputWithMetadata(svc, networkExposureInput{
		id:                     fmt.Sprintf("service:%s:%s", svc.Namespace, svc.Name),
		sourceKind:             "Service",
		sourceRef:              sourceRef,
		namespace:              svc.Namespace,
		name:                   svc.Name,
		addresses:              addresses,
		ports:                  ports,
		protocols:              protocols,
		internetExposed:        internetExposed,
		exposureUnknown:        exposureUnknown,
		exposureReason:         exposureReason,
		networkClassifications: sortedUniqueStrings(classifications),
		confidence:             confidence,
	}))}
}

// serviceAllocatesNodePorts reports whether a LoadBalancer Service has
// NodePorts: one is already allocated, or allocateLoadBalancerNodePorts is
// unset or true, in which case the API server allocates them.
func serviceAllocatesNodePorts(svc *corev1.Service) bool {
	for _, port := range svc.Spec.Ports {
		if port.NodePort != 0 {
			return true
		}
	}
	return svc.Spec.AllocateLoadBalancerNodePorts == nil || *svc.Spec.AllocateLoadBalancerNodePorts
}

func ingressNetworkExposureArgs(ing *networkingv1.Ingress) []map[string]*llx.RawData {
	if ing == nil {
		return nil
	}

	statusAddresses := ingressStatusAddresses(ing)
	specHostnames := ingressSpecHostnames(ing)
	addresses := ingressExposureAddresses(ing)
	classifications := classifyAddresses(addresses)

	// Reachability follows the address the controller actually published, not the
	// rule hostnames. A rule host only matches the Host header of a request that
	// already reached the load balancer, so an internal load balancer fronting
	// public-looking names stays reachable only inside the VPC. The rule hostnames
	// are consulted solely while no address has been published, where they are the
	// one available signal of what the Ingress intends to serve.
	reachabilityAddresses := statusAddresses
	if len(reachabilityAddresses) == 0 {
		reachabilityAddresses = specHostnames
	}
	reachability := classifyAddresses(reachabilityAddresses)
	internetExposed := contains(reachability, "internet") || contains(reachability, "hostname")

	exposureReason := "ingressNoPublishedAddress"
	confidence := "low"
	if hasInternalLoadBalancerAnnotation(ing.Annotations) && !ingressStatusHasUnambiguousPublicAddress(ing) {
		// A declared scheme settles reachability while the published address
		// cannot tell for itself. A public IP or an AWS Application Load Balancer
		// name without the internal- prefix shows the annotation was not honored
		// (a stale scheme on an Ingress another controller serves), so those fall
		// through to the address classification.
		internetExposed = false
		exposureReason = "internalLoadBalancerScheme"
		confidence = "high"
	} else if internetExposed && len(statusAddresses) > 0 {
		exposureReason = "publicIngressAddress"
		confidence = "high"
	} else if internetExposed && len(specHostnames) > 0 {
		exposureReason = "publicIngressHostname"
		confidence = "medium"
	} else if len(statusAddresses) > 0 {
		exposureReason = "privateIngressAddress"
		confidence = "high"
	} else if len(specHostnames) > 0 {
		// A rule hostname is a statement of intent, not a published address, so
		// it carries the same lower confidence as its public counterpart above.
		exposureReason = "privateIngressHostname"
		confidence = "medium"
	}

	return []map[string]*llx.RawData{networkExposureArgs(networkExposureInputWithMetadata(ing, networkExposureInput{
		id:                     fmt.Sprintf("ingress:%s:%s", ing.Namespace, ing.Name),
		sourceKind:             "Ingress",
		sourceRef:              networkSourceRef("Ingress", ing.Namespace, ing.Name),
		namespace:              ing.Namespace,
		name:                   ing.Name,
		addresses:              addresses,
		ports:                  ingressPortDicts(ing),
		protocols:              ingressProtocols(ing),
		internetExposed:        internetExposed,
		exposureReason:         exposureReason,
		networkClassifications: sortedUniqueStrings(classifications),
		confidence:             confidence,
	}))}
}

func gatewayNetworkExposureArgs(gw *gatewayv1.Gateway) []map[string]*llx.RawData {
	if gw == nil {
		return nil
	}

	ctx := gatewayNetworkExposureContext(gw)
	return []map[string]*llx.RawData{networkExposureArgs(networkExposureInputWithMetadata(gw, networkExposureInput{
		id:                     fmt.Sprintf("gateway:%s:%s", gw.Namespace, gw.Name),
		sourceKind:             "Gateway",
		sourceRef:              networkSourceRef("Gateway", gw.Namespace, gw.Name),
		namespace:              gw.Namespace,
		name:                   gw.Name,
		addresses:              ctx.addresses,
		ports:                  gatewayPortDicts(gw),
		protocols:              gatewayProtocols(gw),
		internetExposed:        ctx.internetExposed,
		exposureReason:         ctx.exposureReason,
		networkClassifications: ctx.classifications,
		confidence:             ctx.confidence,
	}))}
}

type networkExposureContext struct {
	addresses       []string
	classifications []string
	internetExposed bool
	exposureReason  string
	confidence      string
}

func gatewayNetworkExposureContext(gw *gatewayv1.Gateway) networkExposureContext {
	addresses := gatewayExposureAddresses(gw)
	classifications := classifyAddresses(addresses)
	internetExposed := contains(classifications, "internet") || contains(classifications, "hostname")
	exposureReason := "gatewayNoPublishedAddress"
	confidence := "low"
	if internetExposed {
		exposureReason = "gatewayPublicAddress"
		confidence = "high"
	} else if len(addresses) > 0 {
		exposureReason = "gatewayPrivateAddress"
		confidence = "high"
	}

	return networkExposureContext{
		addresses:       addresses,
		classifications: sortedUniqueStrings(classifications),
		internetExposed: internetExposed,
		exposureReason:  exposureReason,
		confidence:      confidence,
	}
}

func gatewayRouteNetworkExposureArgs(u *unstructured.Unstructured, gatewayContexts map[string]networkExposureContext) []map[string]*llx.RawData {
	if u == nil || u.GroupVersionKind().Group != "gateway.networking.k8s.io" {
		return nil
	}

	protocols := gatewayRouteProtocols(u.GetKind())
	if len(protocols) == 0 {
		return nil
	}

	spec := nestedMap(u.Object, "spec")
	routeHostnames := stringSlice(spec["hostnames"])
	parentRefs := gatewayRouteParentRefs(u.GetNamespace(), nestedSlice(spec, "parentRefs"))
	effectiveParentRefs := parentRefs
	if acceptedParents, observed := gatewayRouteAcceptedParentRefs(u, parentRefs); observed {
		effectiveParentRefs = filterAcceptedGatewayRouteParentRefs(parentRefs, acceptedParents)
	}
	parentObserved, parentInternetExposed := gatewayRouteParentExposure(effectiveParentRefs, gatewayContexts)
	addresses := sortedUniqueStrings(append(routeHostnames, gatewayRouteParentAddresses(effectiveParentRefs, gatewayContexts)...))
	classifications := classifyAddresses(addresses)
	hostnameClassifications := classifyAddresses(routeHostnames)
	hostnameExposed := len(routeHostnames) > 0 && (contains(hostnameClassifications, "internet") || contains(hostnameClassifications, "hostname"))
	internetExposed := parentInternetExposed || (!parentObserved && hostnameExposed)
	exposureReason := gatewayRouteExposureReason(routeHostnames, effectiveParentRefs, gatewayContexts, classifications, internetExposed)
	confidence := "medium"
	if len(routeHostnames) == 0 && len(addresses) == 0 {
		confidence = "low"
	}
	if len(effectiveParentRefs) == 0 {
		internetExposed = false
		exposureReason = "gatewayRouteNoParentRef"
		confidence = "low"
	}
	if accepted, observed := gatewayRouteAccepted(u); observed && !accepted {
		internetExposed = false
		exposureReason = "gatewayRouteNotAccepted"
		confidence = "low"
	}

	return []map[string]*llx.RawData{networkExposureArgs(networkExposureInputWithObjectMetadata(u, networkExposureInput{
		id:                     fmt.Sprintf("%s:%s:%s", strings.ToLower(u.GetKind()), u.GetNamespace(), u.GetName()),
		sourceKind:             u.GetKind(),
		sourceRef:              unstructuredSourceRef(u),
		namespace:              u.GetNamespace(),
		name:                   u.GetName(),
		addresses:              addresses,
		ports:                  gatewayRoutePortDicts(spec),
		protocols:              protocols,
		internetExposed:        internetExposed,
		exposureReason:         exposureReason,
		networkClassifications: classifications,
		routes:                 effectiveParentRefs,
		confidence:             confidence,
	}))}
}

func networkPolicyCoverageArgs(policy *networkingv1.NetworkPolicy) (map[string]*llx.RawData, error) {
	if policy == nil {
		return networkPolicyCoverageRawArgs("", "", "", nil, nil, false, false, nil), nil
	}

	selector, err := convert.JsonToDict(policy.Spec.PodSelector)
	if err != nil {
		return nil, err
	}

	policyTypes := effectiveNetworkPolicyTypes(policy)
	ingressIsolated := contains(policyTypes, string(networkingv1.PolicyTypeIngress))
	egressIsolated := contains(policyTypes, string(networkingv1.PolicyTypeEgress))
	defaultDenyIngress := ingressIsolated && !networkPolicyIngressAllowsAll(policy.Spec.Ingress)
	defaultDenyEgress := egressIsolated && !networkPolicyEgressAllowsAll(policy.Spec.Egress)
	gaps := []string{}
	if !ingressIsolated {
		gaps = append(gaps, "primary ingress is not isolated by this policy")
	} else if !defaultDenyIngress {
		gaps = append(gaps, "primary ingress allows all traffic")
	}
	if !egressIsolated {
		gaps = append(gaps, "primary egress is not isolated by this policy")
	} else if !defaultDenyEgress {
		gaps = append(gaps, "primary egress allows all traffic")
	}
	gaps = append(gaps, "secondary interface coverage requires MultiNetworkPolicy or CNI-specific policy inventory")

	ref := networkSourceRef("NetworkPolicy", policy.Namespace, policy.Name)
	return networkPolicyCoverageRawArgs(
		fmt.Sprintf("networkpolicy:%s:%s", policy.Namespace, policy.Name),
		policy.Namespace,
		ref,
		selector,
		[]string{ref},
		defaultDenyIngress,
		defaultDenyEgress,
		gaps,
	), nil
}

type nativeNetworkPolicyCoverageAggregate struct {
	namespace          string
	selector           map[string]any
	nativePolicies     []string
	ingressIsolated    bool
	egressIsolated     bool
	ingressAllowsAll   bool
	egressAllowsAll    bool
	defaultDenyIngress bool
	defaultDenyEgress  bool
}

func networkPolicyCoverageArgsFromPolicies(items []any) ([]map[string]*llx.RawData, error) {
	groups := map[string]*nativeNetworkPolicyCoverageAggregate{}
	keys := []string{}

	for _, item := range items {
		policy, ok := item.(*mqlK8sNetworkpolicy)
		if !ok || policy.obj == nil {
			continue
		}
		selector, err := convert.JsonToDict(policy.obj.Spec.PodSelector)
		if err != nil {
			return nil, err
		}
		key, err := nativeNetworkPolicyCoverageKey(policy.obj.Namespace, selector)
		if err != nil {
			return nil, err
		}
		group, ok := groups[key]
		if !ok {
			group = &nativeNetworkPolicyCoverageAggregate{
				namespace: policy.obj.Namespace,
				selector:  selector,
			}
			groups[key] = group
			keys = append(keys, key)
		}

		ref := networkSourceRef("NetworkPolicy", policy.obj.Namespace, policy.obj.Name)
		group.nativePolicies = append(group.nativePolicies, ref)
		policyTypes := effectiveNetworkPolicyTypes(policy.obj)
		if contains(policyTypes, string(networkingv1.PolicyTypeIngress)) {
			group.ingressIsolated = true
			group.ingressAllowsAll = group.ingressAllowsAll || networkPolicyIngressAllowsAll(policy.obj.Spec.Ingress)
		}
		if contains(policyTypes, string(networkingv1.PolicyTypeEgress)) {
			group.egressIsolated = true
			group.egressAllowsAll = group.egressAllowsAll || networkPolicyEgressAllowsAll(policy.obj.Spec.Egress)
		}
	}

	for _, key := range keys {
		group := groups[key]
		group.defaultDenyIngress = group.ingressIsolated && !group.ingressAllowsAll
		group.defaultDenyEgress = group.egressIsolated && !group.egressAllowsAll
	}
	foldBroaderNativeNetworkPolicyCoverage(groups)

	sort.Strings(keys)
	out := make([]map[string]*llx.RawData, 0, len(keys))
	for _, key := range keys {
		group := groups[key]
		gaps := []string{}
		if !group.ingressIsolated {
			gaps = append(gaps, "primary ingress is not isolated by selected policies")
		} else if !group.defaultDenyIngress {
			gaps = append(gaps, "primary ingress allows all traffic")
		}
		if !group.egressIsolated {
			gaps = append(gaps, "primary egress is not isolated by selected policies")
		} else if !group.defaultDenyEgress {
			gaps = append(gaps, "primary egress allows all traffic")
		}
		gaps = append(gaps, "secondary interface coverage requires MultiNetworkPolicy or CNI-specific policy inventory")
		group.nativePolicies = sortedUniqueStrings(group.nativePolicies)

		out = append(out, networkPolicyCoverageRawArgs(
			fmt.Sprintf("networkpolicy:%s:%s", group.namespace, shortHashString(key)),
			group.namespace,
			strings.Join(group.nativePolicies, ","),
			group.selector,
			group.nativePolicies,
			group.defaultDenyIngress,
			group.defaultDenyEgress,
			gaps,
		))
	}
	return out, nil
}

func foldBroaderNativeNetworkPolicyCoverage(groups map[string]*nativeNetworkPolicyCoverageAggregate) {
	for _, group := range groups {
		for _, candidate := range groups {
			if group == candidate || group.namespace != candidate.namespace {
				continue
			}
			if !nativeNetworkPolicySelectorCovers(candidate.selector, group.selector) {
				continue
			}
			if candidate.defaultDenyIngress && !group.defaultDenyIngress && !group.ingressAllowsAll {
				group.ingressIsolated = true
				group.defaultDenyIngress = true
				group.nativePolicies = append(group.nativePolicies, candidate.nativePolicies...)
			}
			if candidate.defaultDenyEgress && !group.defaultDenyEgress && !group.egressAllowsAll {
				group.egressIsolated = true
				group.defaultDenyEgress = true
				group.nativePolicies = append(group.nativePolicies, candidate.nativePolicies...)
			}
		}
	}
}

func nativeNetworkPolicySelectorCovers(candidate, target map[string]any) bool {
	if selectorIsEmpty(candidate) {
		return true
	}
	if selectorIsEmpty(target) {
		return false
	}
	candidateLabels := selectorMatchLabels(candidate)
	targetLabels := selectorMatchLabels(target)
	for key, value := range candidateLabels {
		if targetLabels[key] != value {
			return false
		}
	}
	// Every pod the target selects must also meet each of the candidate's
	// matchExpressions, or the candidate does not cover all of them.
	targetExpressions := nestedSlice(target, "matchExpressions")
	for _, expression := range nestedSlice(candidate, "matchExpressions") {
		if !labelSelectorRequirementImplied(expression, targetLabels, targetExpressions) {
			return false
		}
	}
	return true
}

// labelSelectorRequirementImplied reports whether every pod that has the
// target's matchLabels and meets the target's matchExpressions also meets the
// requirement. Only what follows from the target's own terms counts: the same
// requirement, an In or Exists met by a matchLabels value, or a NotIn that a
// matchLabels value lies outside of.
func labelSelectorRequirementImplied(requirement any, targetLabels map[string]string, targetExpressions []any) bool {
	req, ok := requirement.(map[string]any)
	if !ok {
		return false
	}
	normalized := normalizedLabelSelectorRequirement(req)
	for _, expression := range targetExpressions {
		if other, ok := expression.(map[string]any); ok && slices.Equal(normalized, normalizedLabelSelectorRequirement(other)) {
			return true
		}
	}
	value, hasLabel := targetLabels[stringValue(req["key"])]
	values := stringSlice(req["values"])
	switch stringValue(req["operator"]) {
	case string(metav1.LabelSelectorOpIn):
		return hasLabel && slices.Contains(values, value)
	case string(metav1.LabelSelectorOpNotIn):
		return hasLabel && !slices.Contains(values, value)
	case string(metav1.LabelSelectorOpExists):
		return hasLabel
	default:
		return false
	}
}

// normalizedLabelSelectorRequirement returns a requirement's key, operator and
// sorted values, so two spellings of one requirement compare equal.
func normalizedLabelSelectorRequirement(req map[string]any) []string {
	values := slices.Clone(stringSlice(req["values"]))
	slices.Sort(values)
	return append([]string{stringValue(req["key"]), stringValue(req["operator"])}, values...)
}

func selectorMatchLabels(selector map[string]any) map[string]string {
	out := map[string]string{}
	for key, value := range nestedMap(selector, "matchLabels") {
		// Preserve genuine empty-string label values (matchLabels: {role: ""}
		// legitimately selects pods whose label is the empty string); only skip
		// non-string values. Using stringValue here would conflate the two.
		switch v := value.(type) {
		case string:
			out[key] = strings.TrimSpace(v)
		case *string:
			if v != nil {
				out[key] = strings.TrimSpace(*v)
			}
		}
	}
	return out
}

func nativeNetworkPolicyCoverageKey(namespace string, selector map[string]any) (string, error) {
	raw, err := json.Marshal(selector)
	if err != nil {
		return "", err
	}
	return namespace + "\x00" + string(raw), nil
}

func shortHashString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:12]
}

func networkPolicyCoverageRawArgs(id, namespace, policyRef string, selector map[string]any, nativePolicies []string, defaultDenyIngress, defaultDenyEgress bool, gaps []string) map[string]*llx.RawData {
	if selector == nil {
		selector = map[string]any{}
	}
	return map[string]*llx.RawData{
		"__id":                             llx.StringData(id),
		"workloadRef":                      llx.StringData(""),
		"policyRef":                        llx.StringData(policyRef),
		"namespace":                        llx.StringData(namespace),
		"podSelector":                      llx.DictData(selector),
		"interfaces":                       stringArrayData([]string{"primary"}),
		"nativeNetworkPolicies":            stringArrayData(nativePolicies),
		"adminNetworkPolicies":             stringArrayData(nil),
		"multiNetworkPolicies":             stringArrayData(nil),
		"calicoPolicies":                   stringArrayData(nil),
		"ciliumPolicies":                   stringArrayData(nil),
		"defaultDenyIngress":               llx.BoolData(defaultDenyIngress),
		"defaultDenyEgress":                llx.BoolData(defaultDenyEgress),
		"adminDefaultDenyIngress":          llx.BoolData(false),
		"adminDefaultDenyEgress":           llx.BoolData(false),
		"secondaryInterfaceIngressCovered": llx.BoolData(false),
		"secondaryInterfaceEgressCovered":  llx.BoolData(false),
		"coverageGaps":                     stringArrayData(gaps),
	}
}

type networkInventorySettings struct {
	hbnEnabled                bool
	hbnIncludeLegacyResources bool
	multiNetworkPolicyEnabled bool
	publicCIDRs               map[string]struct{}
	privateCIDRs              map[string]struct{}
	trustedEgressCIDRs        map[string]struct{}
}

type networkInventoryOption struct {
	HBN struct {
		Enabled                *bool `json:"enabled"`
		IncludeLegacyResources *bool `json:"includeLegacyResources"`
	} `json:"hbn"`
	MultiNetworkPolicy struct {
		Enabled *bool `json:"enabled"`
	} `json:"multiNetworkPolicy"`
	Classifications struct {
		PublicCIDRs        []string `json:"publicCidrs"`
		PrivateCIDRs       []string `json:"privateCidrs"`
		TrustedEgressCIDRs []string `json:"trustedEgressCidrs"`
	} `json:"classifications"`
}

type egressRouteInput struct {
	id                     string
	sourceRef              string
	vrf                    string
	network                string
	destinations           []string
	cidrs                  []string
	publicCidrs            []string
	nat                    bool
	nodeStatuses           []string
	bgpPeerings            []string
	classification         string
	metadataClassification string
	owner                  string
	confidence             string
}

type egressNatInput struct {
	id                     string
	sourceRef              string
	vrf                    string
	network                string
	addresses              []string
	cidrs                  []string
	publicCidrs            []string
	nodeStatuses           []string
	classification         string
	metadataClassification string
	owner                  string
}

func networkInventorySettingsFromRuntime(rt *plugin.Runtime) networkInventorySettings {
	settings := networkInventorySettings{
		hbnEnabled:                true,
		hbnIncludeLegacyResources: true,
		multiNetworkPolicyEnabled: true,
		publicCIDRs:               map[string]struct{}{},
		privateCIDRs:              map[string]struct{}{},
		trustedEgressCIDRs:        map[string]struct{}{},
	}
	conn, ok := rt.Connection.(shared.Connection)
	if !ok || conn.InventoryConfig() == nil || conn.InventoryConfig().Options == nil {
		return settings
	}
	raw := conn.InventoryConfig().Options["kubernetesNetworkInventory"]
	if strings.TrimSpace(raw) == "" {
		return settings
	}

	var option networkInventoryOption
	if err := yaml.Unmarshal([]byte(raw), &option); err != nil {
		log.Debug().Err(err).Str("option", "kubernetesNetworkInventory").Msg("failed to parse Kubernetes network inventory options")
		return settings
	}
	if option.HBN.Enabled != nil {
		settings.hbnEnabled = *option.HBN.Enabled
	}
	if option.HBN.IncludeLegacyResources != nil {
		settings.hbnIncludeLegacyResources = *option.HBN.IncludeLegacyResources
	}
	if option.MultiNetworkPolicy.Enabled != nil {
		settings.multiNetworkPolicyEnabled = *option.MultiNetworkPolicy.Enabled
	}
	settings.publicCIDRs = stringSet(option.Classifications.PublicCIDRs)
	settings.privateCIDRs = stringSet(option.Classifications.PrivateCIDRs)
	settings.trustedEgressCIDRs = stringSet(option.Classifications.TrustedEgressCIDRs)
	return settings
}

func enabledHBNOptionalKinds(settings networkInventorySettings, kinds []string) []string {
	if !settings.hbnEnabled {
		return nil
	}
	out := make([]string, 0, len(kinds))
	for _, kind := range kinds {
		if !settings.hbnIncludeLegacyResources && isLegacyHBNKind(kind) {
			continue
		}
		out = append(out, kind)
	}
	return out
}

func enabledNetworkPolicyCoverageKinds(settings networkInventorySettings) []string {
	out := make([]string, 0, len(optionalNetworkPolicyCoverageKinds))
	for _, kind := range optionalNetworkPolicyCoverageKinds {
		if !settings.multiNetworkPolicyEnabled && isMultiNetworkPolicyKind(kind) {
			continue
		}
		out = append(out, kind)
	}
	return out
}

func isLegacyHBNKind(kind string) bool {
	return strings.Contains(kind, ".network.t-caas.telekom.com") ||
		strings.Contains(kind, ".networking.t-caas.telekom.com") ||
		strings.Contains(kind, ".hbn.t-caas.telekom.com")
}

func isMultiNetworkPolicyKind(kind string) bool {
	return strings.Contains(kind, "multi-networkpolicies") || strings.Contains(kind, "multinetworkpolicies")
}

func optionalK8sResources(rt *plugin.Runtime, kinds ...string) ([]runtime.Object, error) {
	return optionalListedK8sResources(rt, scopedResources, kinds...)
}

func optionalListedK8sResources(rt *plugin.Runtime, list resourceListFn, kinds ...string) ([]runtime.Object, error) {
	out, _, err := listOptionalKinds(rt, list, kinds...)
	return out, err
}

// optionalKindVersions lists one optional kind that the cluster may serve under
// several API versions or groups. Unlike a derivation over several kinds, it
// has no partial answer when every served version is refused: that refusal is
// the answer.
func optionalKindVersions(rt *plugin.Runtime, list resourceListFn, kinds ...string) ([]runtime.Object, error) {
	out, refusal, err := listOptionalKinds(rt, list, kinds...)
	if err != nil {
		return nil, err
	}
	if refusal != nil {
		return nil, refusal
	}
	return out, nil
}

// listOptionalKinds lists the kinds the cluster serves. refusal is set when the
// API server refused some of them and none could be read.
func listOptionalKinds(rt *plugin.Runtime, list resourceListFn, kinds ...string) (out []runtime.Object, refusal error, err error) {
	kt, err := k8sProvider(rt.Connection)
	if err != nil {
		return nil, nil, err
	}

	seen := map[string]struct{}{}
	out = []runtime.Object{}
	read := false
	for _, kind := range kinds {
		result, err := list(kt, kind)
		if err != nil {
			if optionalResourceUnavailable(err) {
				log.Debug().Err(err).Str("kind", kind).Msg("skipping optional Kubernetes resource")
				continue
			}
			// One refused kind among several is a partial answer (ADR 046
			// §8): keep the kinds that could be read rather than failing
			// the whole derivation.
			if isListRefusal(err) {
				log.Warn().Err(err).Str("kind", kind).Msg("no permission to list this Kubernetes kind, leaving it out")
				refusal = err
				continue
			}
			return nil, nil, err
		}
		read = true
		for _, object := range result.Resources {
			u := asUnstructured(object)
			key := kind
			if u != nil {
				gvk := u.GroupVersionKind()
				key = strings.Join([]string{gvk.Group, gvk.Kind, u.GetNamespace(), u.GetName()}, "/") + manifestIDSuffix(rt, object)
			}
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, object)
		}
	}
	if read {
		refusal = nil
	}
	return out, refusal, nil
}

func optionalResourceNotFound(err error) bool {
	return err != nil && (apierrors.IsNotFound(err) || strings.Contains(err.Error(), "could not find api kind"))
}

// optionalResourceUnavailable reports whether an optional kind should read as
// "none here". A kind the cluster does not serve always does. A refused list
// does only on the v13 path: with structured errors it is a Forbidden error,
// because "no Gateways" and "may not list Gateways" are different answers.
func optionalResourceUnavailable(err error) bool {
	if err == nil {
		return false
	}
	if optionalResourceNotFound(err) {
		return true
	}
	if plugin.StructuredErrors() {
		return false
	}
	return apierrors.IsForbidden(err) || strings.Contains(strings.ToLower(err.Error()), "forbidden")
}

func asUnstructured(object runtime.Object) *unstructured.Unstructured {
	if object == nil {
		return nil
	}
	if u, ok := object.(*unstructured.Unstructured); ok {
		return u
	}
	raw, err := runtime.DefaultUnstructuredConverter.ToUnstructured(object)
	if err != nil {
		return nil
	}
	return &unstructured.Unstructured{Object: raw}
}

func gatewayFromUnstructured(u *unstructured.Unstructured) *gatewayv1.Gateway {
	if u == nil || !strings.EqualFold(u.GetKind(), "Gateway") {
		return nil
	}
	var gw gatewayv1.Gateway
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &gw); err != nil {
		return nil
	}
	return &gw
}

func egressRouteInputsFromUnstructured(u *unstructured.Unstructured, settings networkInventorySettings) []egressRouteInput {
	switch u.GetKind() {
	case "VRFRouteConfiguration":
		return vrfRouteConfigurationInputs(u, settings)
	case "BGPPeering":
		return bgpPeeringRouteInputs(u, settings)
	case "NodeNetworkConfig":
		return nodeNetworkConfigRouteInputs(u, settings)
	case "NetworkConfigRevision":
		return networkConfigRevisionRouteInputs(u, settings)
	case "Egress":
		return coilEgressRouteInputs(u, settings)
	default:
		return nil
	}
}

func vrfRouteConfigurationInputs(u *unstructured.Unstructured, settings networkInventorySettings) []egressRouteInput {
	spec := nestedMap(u.Object, "spec")
	cidrs := append(prefixItemsCIDRs(nestedSlice(spec, "import")), prefixItemsCIDRs(nestedSlice(spec, "export"))...)
	cidrs = append(cidrs, stringSlice(spec["aggregate"])...)
	cidrs = append(cidrs, stringSlice(spec["sbrPrefixes"])...)
	cidrs = sortedUniqueStrings(cidrs)

	return []egressRouteInput{newEgressRouteInput(egressRouteInputWithObjectMetadata(u, egressRouteInput{
		id:           fmt.Sprintf("hbn-vrf:%s", u.GetName()),
		sourceRef:    unstructuredSourceRef(u),
		vrf:          stringValue(spec["vrf"]),
		network:      stringValue(spec["routeTarget"]),
		destinations: cidrs,
		cidrs:        cidrs,
		confidence:   "high",
	}), settings)}
}

func bgpPeeringRouteInputs(u *unstructured.Unstructured, settings networkInventorySettings) []egressRouteInput {
	spec := nestedMap(u.Object, "spec")
	cidrs := append(prefixItemsCIDRs(nestedSlice(spec, "import")), prefixItemsCIDRs(nestedSlice(spec, "export"))...)
	network := nestedString(spec, "peeringVlan", "name")
	if network == "" && nestedMap(spec, "loopbackPeer") != nil {
		network = "loopback"
	}

	return []egressRouteInput{newEgressRouteInput(egressRouteInputWithObjectMetadata(u, egressRouteInput{
		id:           fmt.Sprintf("hbn-bgp:%s", u.GetName()),
		sourceRef:    unstructuredSourceRef(u),
		network:      network,
		destinations: cidrs,
		cidrs:        cidrs,
		bgpPeerings:  []string{unstructuredSourceRef(u)},
		confidence:   "high",
	}), settings)}
}

func nodeNetworkConfigRouteInputs(u *unstructured.Unstructured, settings networkInventorySettings) []egressRouteInput {
	spec := nestedMap(u.Object, "spec")
	out := []egressRouteInput{}
	if clusterVRF := nestedMap(spec, "clusterVRF"); clusterVRF != nil {
		out = append(out, vrfMapRouteInput(u, "cluster", "cluster", clusterVRF, settings))
	}
	for name, value := range nestedMap(spec, "fabricVRFs") {
		if vrf, ok := value.(map[string]any); ok {
			out = append(out, vrfMapRouteInput(u, "fabric", name, vrf, settings))
		}
	}
	for name, value := range nestedMap(spec, "localVRFs") {
		if vrf, ok := value.(map[string]any); ok {
			out = append(out, vrfMapRouteInput(u, "local", name, vrf, settings))
		}
	}
	return out
}

func networkConfigRevisionRouteInputs(u *unstructured.Unstructured, settings networkInventorySettings) []egressRouteInput {
	spec := nestedMap(u.Object, "spec")
	out := []egressRouteInput{}
	for _, item := range nestedSlice(spec, "vrf") {
		vrf, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name := stringValue(vrf["name"])
		if name == "" {
			name = stringValue(vrf["vrf"])
		}
		cidrs := append(prefixItemsCIDRs(nestedSlice(vrf, "import")), prefixItemsCIDRs(nestedSlice(vrf, "export"))...)
		cidrs = append(cidrs, stringSlice(vrf["aggregate"])...)
		cidrs = append(cidrs, stringSlice(vrf["sbrPrefixes"])...)
		out = append(out, newEgressRouteInput(egressRouteInputWithObjectMetadata(u, egressRouteInput{
			id:           fmt.Sprintf("hbn-revision-vrf:%s:%s", u.GetName(), name),
			sourceRef:    unstructuredSourceRef(u),
			vrf:          stringValue(vrf["vrf"]),
			network:      stringValue(vrf["routeTarget"]),
			destinations: cidrs,
			cidrs:        cidrs,
			confidence:   revisionConfidence(u),
		}), settings))
	}
	for _, item := range nestedSlice(spec, "bgp") {
		bgp, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name := stringValue(bgp["name"])
		cidrs := append(prefixItemsCIDRs(nestedSlice(bgp, "import")), prefixItemsCIDRs(nestedSlice(bgp, "export"))...)
		out = append(out, newEgressRouteInput(egressRouteInputWithObjectMetadata(u, egressRouteInput{
			id:           fmt.Sprintf("hbn-revision-bgp:%s:%s", u.GetName(), name),
			sourceRef:    unstructuredSourceRef(u),
			network:      nestedString(bgp, "peeringVlan", "name"),
			destinations: cidrs,
			cidrs:        cidrs,
			bgpPeerings:  []string{fmt.Sprintf("%s#bgp/%s", unstructuredSourceRef(u), name)},
			confidence:   revisionConfidence(u),
		}), settings))
	}
	return out
}

func coilEgressRouteInputs(u *unstructured.Unstructured, settings networkInventorySettings) []egressRouteInput {
	destinations := stringSlice(nestedMap(u.Object, "spec")["destinations"])
	return []egressRouteInput{newEgressRouteInput(egressRouteInputWithObjectMetadata(u, egressRouteInput{
		id:           fmt.Sprintf("coil-egress:%s:%s", u.GetNamespace(), u.GetName()),
		sourceRef:    unstructuredSourceRef(u),
		network:      u.GetNamespace(),
		destinations: destinations,
		cidrs:        destinations,
		nat:          true,
		confidence:   "medium",
	}), settings)}
}

func vrfMapRouteInput(u *unstructured.Unstructured, group, name string, vrf map[string]any, settings networkInventorySettings) egressRouteInput {
	cidrs := []string{}
	for _, item := range nestedSlice(vrf, "staticRoutes") {
		if route, ok := item.(map[string]any); ok {
			cidrs = append(cidrs, stringValue(route["prefix"]))
		}
	}
	for _, item := range nestedSlice(vrf, "policyRoutes") {
		route, ok := item.(map[string]any)
		if !ok {
			continue
		}
		cidrs = append(cidrs, nestedString(route, "trafficMatch", "dstPrefix"))
		cidrs = append(cidrs, nestedString(route, "trafficMatch", "srcPrefix"))
	}
	bgpPeerings := []string{}
	for _, item := range nestedSlice(vrf, "bgpPeers") {
		peer, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if address := stringValue(peer["address"]); address != "" {
			bgpPeerings = append(bgpPeerings, address)
		}
		if listenRange := stringValue(peer["listenRange"]); listenRange != "" {
			bgpPeerings = append(bgpPeerings, listenRange)
		}
	}

	return newEgressRouteInput(egressRouteInputWithObjectMetadata(u, egressRouteInput{
		id:           fmt.Sprintf("hbn-node:%s:%s:%s", u.GetName(), group, name),
		sourceRef:    unstructuredSourceRef(u),
		vrf:          name,
		network:      group,
		destinations: cidrs,
		cidrs:        cidrs,
		nodeStatuses: []string{unstructuredSourceRef(u)},
		bgpPeerings:  bgpPeerings,
		confidence:   nodeNetworkConfigConfidence(u),
	}), settings)
}

func egressNatInputsFromUnstructured(u *unstructured.Unstructured, settings networkInventorySettings) []egressNatInput {
	switch u.GetKind() {
	case "Egress":
		spec := nestedMap(u.Object, "spec")
		cidrs := stringSlice(spec["destinations"])
		return []egressNatInput{newEgressNatInput(egressNatInputWithObjectMetadata(u, egressNatInput{
			id:        fmt.Sprintf("coil-egress:%s:%s", u.GetNamespace(), u.GetName()),
			sourceRef: unstructuredSourceRef(u),
			network:   u.GetNamespace(),
			cidrs:     cidrs,
			addresses: coilEgressPoolAnnotations(spec),
		}), settings)}
	case "IPPool":
		spec := nestedMap(u.Object, "spec")
		cidr := stringValue(spec["cidr"])
		if !boolValue(spec["natOutgoing"]) {
			return nil
		}
		return []egressNatInput{newEgressNatInput(egressNatInputWithObjectMetadata(u, egressNatInput{
			id:        fmt.Sprintf("calico-ippool:%s", u.GetName()),
			sourceRef: unstructuredSourceRef(u),
			network:   u.GetName(),
			cidrs:     []string{cidr},
		}), settings)}
	default:
		return nil
	}
}

// uniqueEgressNatInputs keeps the first input of each id, so a Calico IPPool
// listed through both of its API groups is reported once.
func uniqueEgressNatInputs(inputs []egressNatInput) []egressNatInput {
	seen := map[string]struct{}{}
	out := make([]egressNatInput, 0, len(inputs))
	for _, input := range inputs {
		if _, ok := seen[input.id]; ok {
			continue
		}
		seen[input.id] = struct{}{}
		out = append(out, input)
	}
	return out
}

func hbnNetworkExposureArgs(u *unstructured.Unstructured) []map[string]*llx.RawData {
	spec := nestedMap(u.Object, "spec")
	addresses := collectNetworkStrings(spec, []string{
		"address", "addresses", "ip", "ips", "publicIP", "publicIPs",
		"destination", "destinations", "cidr", "cidrs", "prefix", "prefixes",
	})
	classifications := classifyAddresses(addresses)
	internetExposed := contains(classifications, "internet") || contains(classifications, "hostname") || contains(classifyCIDRs(addresses), "publicSourceRange")
	exposureReason := "hbnInboundNoPublishedDestination"
	confidence := "low"
	if internetExposed {
		exposureReason = "hbnInboundPublicDestination"
		confidence = "medium"
	} else if len(addresses) > 0 {
		exposureReason = "hbnInboundPrivateDestination"
		confidence = "medium"
	}

	return []map[string]*llx.RawData{networkExposureArgs(networkExposureInputWithObjectMetadata(u, networkExposureInput{
		id:                     fmt.Sprintf("hbn-%s:%s:%s", strings.ToLower(u.GetKind()), u.GetNamespace(), u.GetName()),
		sourceKind:             u.GetKind(),
		sourceRef:              unstructuredSourceRef(u),
		namespace:              u.GetNamespace(),
		name:                   u.GetName(),
		addresses:              addresses,
		ports:                  hbnPortDicts(spec),
		protocols:              collectNetworkStrings(spec, []string{"protocol", "protocols"}),
		internetExposed:        internetExposed,
		exposureReason:         exposureReason,
		networkClassifications: sortedUniqueStrings(append(classifications, classifyCIDRs(addresses)...)),
		vrf:                    firstNetworkString(spec, []string{"vrf", "vrfRef", "vrfName"}),
		network:                firstNetworkString(spec, []string{"network", "networkRef", "networkName"}),
		routes:                 collectNetworkStrings(spec, []string{"backend", "backends", "service", "services", "workload", "workloads", "destinationRef", "networkRef"}),
		confidence:             confidence,
	}))}
}

func hbnStableEgressRouteInputs(u *unstructured.Unstructured, settings networkInventorySettings) []egressRouteInput {
	spec := nestedMap(u.Object, "spec")
	cidrs := collectNetworkStrings(spec, []string{
		"cidr", "cidrs", "prefix", "prefixes", "subnet", "subnets", "destination",
		"destinations", "aggregate", "aggregates", "sbrPrefix", "sbrPrefixes",
	})
	if len(cidrs) == 0 {
		return nil
	}

	network := firstNetworkString(spec, []string{"network", "networkRef", "networkName", "podNetwork", "podNetworkRef"})
	if network == "" {
		network = u.GetName()
	}
	in := egressRouteInput{
		id:           fmt.Sprintf("hbn-%s:%s:%s", strings.ToLower(u.GetKind()), u.GetNamespace(), u.GetName()),
		sourceRef:    unstructuredSourceRef(u),
		vrf:          firstNetworkString(spec, []string{"vrf", "vrfRef", "vrfName"}),
		network:      network,
		destinations: cidrs,
		cidrs:        cidrs,
		nodeStatuses: collectNetworkStrings(nestedMap(u.Object, "status"), []string{"node", "nodes", "nodeName", "nodeNames"}),
		bgpPeerings:  collectNetworkStrings(spec, []string{"bgpPeer", "bgpPeers", "peer", "peers", "peerAddress", "peerAddresses"}),
		confidence:   "medium",
	}
	if strings.EqualFold(u.GetKind(), "Outbound") || strings.EqualFold(u.GetKind(), "NetworkConnector") {
		in.nat = boolValue(spec["nat"]) || boolValue(spec["masquerade"]) || len(collectNetworkStrings(spec, []string{"nat", "natPool", "natPools", "egressIP", "egressIPs"})) > 0
	}
	return []egressRouteInput{newEgressRouteInput(egressRouteInputWithObjectMetadata(u, in), settings)}
}

func hbnStableEgressNatInputs(u *unstructured.Unstructured, settings networkInventorySettings) []egressNatInput {
	if !strings.EqualFold(u.GetKind(), "Outbound") && !strings.EqualFold(u.GetKind(), "NetworkConnector") {
		return nil
	}
	spec := nestedMap(u.Object, "spec")
	cidrs := collectNetworkStrings(spec, []string{
		"cidr", "cidrs", "prefix", "prefixes", "subnet", "subnets", "destination",
		"destinations", "aggregate", "aggregates", "sbrPrefix", "sbrPrefixes",
	})
	addresses := collectNetworkStrings(spec, []string{"nat", "natPool", "natPools", "egressIP", "egressIPs", "snatIP", "snatIPs"})
	if !boolValue(spec["nat"]) && !boolValue(spec["masquerade"]) && len(addresses) == 0 {
		return nil
	}
	if len(cidrs) == 0 {
		return nil
	}

	network := firstNetworkString(spec, []string{"network", "networkRef", "networkName", "podNetwork", "podNetworkRef"})
	if network == "" {
		network = u.GetName()
	}
	return []egressNatInput{newEgressNatInput(egressNatInputWithObjectMetadata(u, egressNatInput{
		id:           fmt.Sprintf("hbn-nat-%s:%s:%s", strings.ToLower(u.GetKind()), u.GetNamespace(), u.GetName()),
		sourceRef:    unstructuredSourceRef(u),
		vrf:          firstNetworkString(spec, []string{"vrf", "vrfRef", "vrfName"}),
		network:      network,
		addresses:    addresses,
		cidrs:        cidrs,
		nodeStatuses: collectNetworkStrings(nestedMap(u.Object, "status"), []string{"node", "nodes", "nodeName", "nodeNames"}),
	}), settings)}
}

func networkPolicyCoverageArgsFromUnstructured(u *unstructured.Unstructured) []map[string]*llx.RawData {
	spec := nestedMap(u.Object, "spec")
	switch u.GetKind() {
	case "AdminNetworkPolicy", "BaselineAdminNetworkPolicy":
		if u.GroupVersionKind().Group != "policy.networking.k8s.io" {
			return nil
		}
		return []map[string]*llx.RawData{adminNetworkPolicyCoverageArgs(u)}
	case "MultiNetworkPolicy":
		policyTypes := effectiveUnstructuredPolicyTypes(spec)
		ingressObserved := contains(policyTypes, string(networkingv1.PolicyTypeIngress))
		egressObserved := contains(policyTypes, string(networkingv1.PolicyTypeEgress))
		ingressAllowsAll := ingressObserved && unstructuredNetworkPolicyRulesAllowAll(nestedSlice(spec, "ingress"))
		egressAllowsAll := egressObserved && unstructuredNetworkPolicyRulesAllowAll(nestedSlice(spec, "egress"))
		ingressCovered := ingressObserved && !ingressAllowsAll
		egressCovered := egressObserved && !egressAllowsAll
		gaps := []string{}
		if !ingressObserved {
			gaps = append(gaps, "secondary ingress policy was not observed")
		} else if ingressAllowsAll {
			gaps = append(gaps, "secondary ingress allows all traffic")
		}
		if !egressObserved {
			gaps = append(gaps, "secondary egress policy was not observed")
		} else if egressAllowsAll {
			gaps = append(gaps, "secondary egress allows all traffic")
		}
		policyFor := u.GetAnnotations()["k8s.v1.cni.cncf.io/policy-for"]
		interfaces := []string{"secondary"}
		if policyFor != "" {
			interfaces = append(interfaces, policyFor)
		}
		return []map[string]*llx.RawData{networkPolicyCoverageRawArgsWithSources(
			fmt.Sprintf("multinetworkpolicy:%s:%s", u.GetNamespace(), u.GetName()),
			u.GetNamespace(),
			unstructuredSourceRef(u),
			nestedMap(spec, "podSelector"),
			interfaces,
			nil,
			nil,
			[]string{unstructuredSourceRef(u)},
			nil,
			nil,
			false,
			false,
			false,
			false,
			ingressCovered,
			egressCovered,
			gaps,
		)}
	case "NetworkPolicy", "GlobalNetworkPolicy":
		if u.GroupVersionKind().Group != "crd.projectcalico.org" {
			return nil
		}
		return []map[string]*llx.RawData{cniPolicyCoverageArgs(u, "calico")}
	case "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy":
		return []map[string]*llx.RawData{cniPolicyCoverageArgs(u, "cilium")}
	default:
		return nil
	}
}

func adminNetworkPolicyCoverageArgs(u *unstructured.Unstructured) map[string]*llx.RawData {
	spec := nestedMap(u.Object, "spec")
	ingressRules := nestedSlice(spec, "ingress")
	egressRules := nestedSlice(spec, "egress")
	ingressCovered := len(ingressRules) > 0
	egressCovered := len(egressRules) > 0
	defaultDenyIngress := adminNetworkPolicyHasCatchAllDenyAction(ingressRules, "from")
	defaultDenyEgress := adminNetworkPolicyHasCatchAllDenyAction(egressRules, "to")
	// Only an AdminNetworkPolicy Allow is final. A BaselineAdminNetworkPolicy
	// is evaluated after NetworkPolicy, so its allows never override a
	// NetworkPolicy default deny.
	isBaseline := u.GetKind() == "BaselineAdminNetworkPolicy"
	gaps := []string{}
	if !ingressCovered {
		gaps = append(gaps, "admin network policy ingress was not observed")
	} else if !defaultDenyIngress {
		if !isBaseline && adminNetworkPolicyHasCatchAllAllowAction(ingressRules, "from") {
			gaps = append(gaps, "admin network policy ingress allows all traffic")
		}
		gaps = append(gaps, "admin network policy ingress does not define catch-all deny traffic")
	}
	if !egressCovered {
		gaps = append(gaps, "admin network policy egress was not observed")
	} else if !defaultDenyEgress {
		if !isBaseline && adminNetworkPolicyHasCatchAllAllowAction(egressRules, "to") {
			gaps = append(gaps, "admin network policy egress allows all traffic")
		}
		gaps = append(gaps, "admin network policy egress does not define catch-all deny traffic")
	}

	return networkPolicyCoverageRawArgsWithSources(
		fmt.Sprintf("%s:%s", strings.ToLower(u.GetKind()), u.GetName()),
		u.GetNamespace(),
		unstructuredSourceRef(u),
		nestedMap(spec, "subject"),
		[]string{"primary"},
		nil,
		[]string{unstructuredSourceRef(u)},
		nil,
		nil,
		nil,
		defaultDenyIngress,
		defaultDenyEgress,
		defaultDenyIngress,
		defaultDenyEgress,
		false,
		false,
		gaps,
	)
}

func adminNetworkPolicyHasCatchAllDenyAction(rules []any, peerField string) bool {
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if len(nestedSlice(rule, "ports")) > 0 {
			continue
		}
		action := stringValue(rule["action"])
		switch {
		case strings.EqualFold(action, "Deny"):
			// A deny is the evidence of default-deny, so its networks are
			// read strictly.
			if adminNetworkPolicyRuleHasCatchAllPeers(rule, peerField, true) {
				return true
			}
		case strings.EqualFold(action, "Allow"),
			strings.EqualFold(action, "Pass"):
			if adminNetworkPolicyRuleHasCatchAllPeers(rule, peerField, false) {
				return false
			}
		}
	}
	return false
}

// adminNetworkPolicyHasCatchAllAllowAction reports whether an AdminNetworkPolicy
// Allow reaches every pod, every node, or every IPv4 or IPv6 address before a
// Deny or Pass decides that traffic. Such an Allow is final and overrides a
// NetworkPolicy default deny. A narrow Allow admits only its peers, and a
// catch-all Pass hands the traffic to NetworkPolicy, so neither opens the
// direction. An Allow whose ports cover every port of a protocol counts as
// having no ports. Networks of Allow rules add up across rules, and a Deny
// or Pass decides only the peer kinds it covers whole, so a Deny of every
// namespace still lets a later Allow of every IPv4 address through.
func adminNetworkPolicyHasCatchAllAllowAction(rules []any, peerField string) bool {
	var podsDecided, nodesDecided, v4Decided, v6Decided bool
	var allowedNetworks []string
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		ports := nestedSlice(rule, "ports")
		peers := nestedSlice(rule, peerField)
		action := stringValue(rule["action"])
		switch {
		case strings.EqualFold(action, "Allow"):
			if len(ports) > 0 && !adminNetworkPolicyPortsCoverAProtocol(ports) {
				continue
			}
			if len(peers) == 0 {
				return true
			}
			for _, peer := range peers {
				peerMap, ok := peer.(map[string]any)
				if !ok {
					continue
				}
				if !podsDecided && adminNetworkPolicyPeerSelectsAllPods(peerMap) {
					return true
				}
				if !nodesDecided && adminNetworkPolicyPeerSelectsAllNodes(peerMap) {
					return true
				}
				allowedNetworks = append(allowedNetworks, stringSlice(peerMap["networks"])...)
			}
			v4, v6 := networksContainAllAddressesByFamily(allowedNetworks, false)
			if (v4 && !v4Decided) || (v6 && !v6Decided) {
				return true
			}
		case strings.EqualFold(action, "Deny"),
			strings.EqualFold(action, "Pass"):
			// A Deny or Pass with ports decides only those ports, so it
			// shadows nothing.
			if len(ports) > 0 {
				continue
			}
			if len(peers) == 0 {
				return false
			}
			var networks []string
			for _, peer := range peers {
				peerMap, ok := peer.(map[string]any)
				if !ok {
					continue
				}
				podsDecided = podsDecided || adminNetworkPolicyPeerSelectsAllPods(peerMap)
				nodesDecided = nodesDecided || adminNetworkPolicyPeerSelectsAllNodes(peerMap)
				networks = append(networks, stringSlice(peerMap["networks"])...)
			}
			v4, v6 := networksContainAllAddressesByFamily(networks, true)
			v4Decided = v4Decided || v4
			v6Decided = v6Decided || v6
			if podsDecided && nodesDecided && v4Decided && v6Decided {
				return false
			}
		}
	}
	return false
}

// adminNetworkPolicyPortsCoverAProtocol reports whether an AdminNetworkPolicy
// rule's ports, port numbers and port ranges taken together, hold every port
// 1 to 65535 of at least one protocol (TCP when none is set). Named ports are
// not counted.
func adminNetworkPolicyPortsCoverAProtocol(ports []any) bool {
	type portInterval struct{ start, end int64 }
	byProtocol := map[string][]portInterval{}
	add := func(spec map[string]any, start, end int64) {
		protocol := strings.ToUpper(stringValue(spec["protocol"]))
		if protocol == "" {
			protocol = "TCP"
		}
		byProtocol[protocol] = append(byProtocol[protocol], portInterval{start, end})
	}
	for _, item := range ports {
		port, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if number := nestedMap(port, "portNumber"); number != nil {
			if n, ok := int64Value(number["port"]); ok {
				add(number, n, n)
			}
		}
		if portRange := nestedMap(port, "portRange"); portRange != nil {
			start, okStart := int64Value(portRange["start"])
			end, okEnd := int64Value(portRange["end"])
			if okStart && okEnd && start <= end {
				add(portRange, start, end)
			}
		}
	}
	for _, intervals := range byProtocol {
		slices.SortFunc(intervals, func(a, b portInterval) int { return cmp.Compare(a.start, b.start) })
		next := int64(1)
		for _, iv := range intervals {
			if iv.start > next {
				break
			}
			next = max(next, iv.end+1)
		}
		if next > 65535 {
			return true
		}
	}
	return false
}

// adminNetworkPolicyRuleHasCatchAllPeers reports whether a rule's peers match
// every peer: no peers at all, or networks that together, across all of the
// rule's peers, hold every IPv4 or every IPv6 address, or an empty
// namespaces, pods or nodes selector. strict, the reading for a deny, requires
// every IPv4 and every IPv6 address and reads the networks never wider than
// written (see networksContainAllAddresses). It does not count selectors: an
// empty namespaces or pods selector covers only the cluster's pods and an
// empty nodes selector only its nodes, not addresses outside the cluster.
func adminNetworkPolicyRuleHasCatchAllPeers(rule map[string]any, peerField string, strict bool) bool {
	peers := nestedSlice(rule, peerField)
	if len(peers) == 0 {
		return true
	}
	if !strict && slices.ContainsFunc(peers, adminNetworkPolicyPeerSelectsAll) {
		return true
	}
	var networks []string
	for _, peer := range peers {
		if peerMap, ok := peer.(map[string]any); ok {
			networks = append(networks, stringSlice(peerMap["networks"])...)
		}
	}
	return networksContainAllAddresses(networks, strict)
}

// adminNetworkPolicyPeerSelectsAll reports whether a peer selects every pod
// or every node (see adminNetworkPolicyPeerSelectsAllPods and
// adminNetworkPolicyPeerSelectsAllNodes).
func adminNetworkPolicyPeerSelectsAll(peer any) bool {
	peerMap, ok := peer.(map[string]any)
	if !ok {
		return false
	}
	return adminNetworkPolicyPeerSelectsAllPods(peerMap) || adminNetworkPolicyPeerSelectsAllNodes(peerMap)
}

// adminNetworkPolicyPeerSelectsAllPods reports whether a peer has a namespaces
// selector that matches every namespace, or a pods peer whose
// namespaceSelector matches every namespace and whose podSelector is empty.
func adminNetworkPolicyPeerSelectsAllPods(peer map[string]any) bool {
	if namespaces := nestedMap(peer, "namespaces"); namespaces != nil && selectorMatchesEveryNamespace(namespaces) {
		return true
	}
	if pods := nestedMap(peer, "pods"); pods != nil {
		return selectorMatchesEveryNamespace(nestedMap(pods, "namespaceSelector")) && selectorIsEmpty(nestedMap(pods, "podSelector"))
	}
	return false
}

// adminNetworkPolicyPeerSelectsAllNodes reports whether a peer has an empty
// nodes selector.
func adminNetworkPolicyPeerSelectsAllNodes(peer map[string]any) bool {
	nodes := nestedMap(peer, "nodes")
	return nodes != nil && selectorIsEmpty(nodes)
}

// selectorMatchesEveryNamespace reports whether a namespace selector is empty
// or only requires that kubernetes.io/metadata.name exists, a label that
// Kubernetes sets on every namespace. A missing selector (nil) also counts
// as every namespace: the AdminNetworkPolicy API requires
// pods.namespaceSelector, so nil only comes from invalid input, and reading
// it as every namespace leans toward reporting an allow-all, the safe side
// for this check.
func selectorMatchesEveryNamespace(selector map[string]any) bool {
	if selectorIsEmpty(selector) {
		return true
	}
	if matchLabels, ok := selector["matchLabels"].(map[string]any); ok && len(matchLabels) > 0 {
		return false
	}
	for _, item := range nestedSlice(selector, "matchExpressions") {
		expr, ok := item.(map[string]any)
		if !ok || stringValue(expr["key"]) != "kubernetes.io/metadata.name" || stringValue(expr["operator"]) != "Exists" {
			return false
		}
	}
	return true
}

// networksContainAllAddresses reports whether CIDRs, taken together, hold every
// IPv4 or every IPv6 address, as netx judges them. With strict, they must hold
// every IPv4 and every IPv6 address, since a deny of one family leaves the
// other open, and each entry is read never wider than written: a CIDR with
// host bits set, an IPv4-mapped IPv6 prefix, or anything that is not a CIDR is
// dropped, and each family is judged on its own entries.
func networksContainAllAddresses(cidrs []string, strict bool) bool {
	if !strict {
		set, _ := netx.ParseAddressSet(cidrs, netx.ParseOptions{})
		return set.ContainsAllAddresses()
	}
	v4, v6 := networksContainAllAddressesByFamily(cidrs, true)
	return v4 && v6
}

// networksContainAllAddressesByFamily reports, per family, whether CIDRs taken
// together hold every IPv4 and every IPv6 address. With strict, each entry is
// read never wider than written, as in networksContainAllAddresses; without,
// an entry counts as netx reads it, host bits and all.
func networksContainAllAddressesByFamily(cidrs []string, strict bool) (bool, bool) {
	var v4, v6 []string
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		p, err := netip.ParsePrefix(c)
		if err != nil {
			continue
		}
		if strict {
			if p != p.Masked() || p.Addr().Is4In6() {
				continue
			}
			c = p.String()
		}
		if p.Addr().Is4() {
			v4 = append(v4, c)
		} else {
			v6 = append(v6, c)
		}
	}
	set4, _ := netx.ParseAddressSet(v4, netx.ParseOptions{})
	set6, _ := netx.ParseAddressSet(v6, netx.ParseOptions{})
	return set4.ContainsAllAddresses(), set6.ContainsAllAddresses()
}

func cniPolicyCoverageArgs(u *unstructured.Unstructured, source string) map[string]*llx.RawData {
	spec := nestedMap(u.Object, "spec")
	ingressCovered := cniPolicyDirectionCovered(spec, source, "ingress")
	egressCovered := cniPolicyDirectionCovered(spec, source, "egress")
	defaultDenyIngress := cniPolicyDefaultDeny(spec, source, "ingress")
	defaultDenyEgress := cniPolicyDefaultDeny(spec, source, "egress")
	gaps := []string{}
	for _, direction := range []string{"ingress", "egress"} {
		covered, defaultDeny := ingressCovered, defaultDenyIngress
		if direction == "egress" {
			covered, defaultDeny = egressCovered, defaultDenyEgress
		}
		switch {
		case !covered:
			gaps = append(gaps, source+" "+direction+" policy was not observed")
		case cniPolicyAllowsAll(spec, source, direction):
			// Allows from every policy engine add up on a pod, so this gap
			// also cancels a default deny from another policy.
			gaps = append(gaps, source+" "+direction+" allows all traffic")
		case !defaultDeny:
			gaps = append(gaps, source+" "+direction+" default-deny was not observed")
		}
	}
	calicoPolicies := []string{}
	ciliumPolicies := []string{}
	if source == "calico" {
		calicoPolicies = []string{unstructuredSourceRef(u)}
	} else {
		ciliumPolicies = []string{unstructuredSourceRef(u)}
	}
	interfaces := []string{"primary"}
	if source == "cilium" && ciliumHostPolicy(spec) {
		// A host policy applies to the nodes it selects, not to pods.
		interfaces = []string{"host"}
	}
	return networkPolicyCoverageRawArgsWithSources(
		fmt.Sprintf("%s:%s:%s", strings.ToLower(u.GetKind()), u.GetNamespace(), u.GetName()),
		u.GetNamespace(),
		unstructuredSourceRef(u),
		selectorFromCniPolicy(spec),
		interfaces,
		nil,
		nil,
		nil,
		calicoPolicies,
		ciliumPolicies,
		defaultDenyIngress,
		defaultDenyEgress,
		false,
		false,
		false,
		false,
		gaps,
	)
}

// ciliumHostPolicy reports whether a Cilium policy is a host policy: it has a
// nodeSelector instead of an endpointSelector (the two are mutually
// exclusive), so it applies to the selected nodes' host endpoints.
func ciliumHostPolicy(spec map[string]any) bool {
	return nestedMap(spec, "nodeSelector") != nil && nestedMap(spec, "endpointSelector") == nil
}

func cniPolicyDirectionCovered(spec map[string]any, source, direction string) bool {
	if len(nestedSlice(spec, direction)) > 0 || len(nestedSlice(spec, direction+"Deny")) > 0 {
		return true
	}
	return source == "calico" && calicoPolicyTypesInclude(spec, direction)
}

func cniPolicyDefaultDeny(spec map[string]any, source, direction string) bool {
	if source == "cilium" {
		hasRules := len(nestedSlice(spec, direction)) > 0 || len(nestedSlice(spec, direction+"Deny")) > 0
		if !hasRules {
			return false
		}
		if enableDefaultDeny := nestedMap(spec, "enableDefaultDeny"); enableDefaultDeny != nil {
			if v, ok := enableDefaultDeny[direction].(bool); ok {
				if !v {
					return false
				}
			}
		}
		for _, item := range nestedSlice(spec, direction+"Deny") {
			rule, ok := item.(map[string]any)
			if ok && cniRuleIsCatchAllDeny(rule, source, direction) {
				return true
			}
		}
		for _, item := range nestedSlice(spec, direction) {
			rule, ok := item.(map[string]any)
			if ok && ciliumAllowRuleAllowsAll(rule, direction) {
				return false
			}
		}
		return len(nestedSlice(spec, direction)) > 0
	}
	if calicoPolicyTypesInclude(spec, direction) && len(nestedSlice(spec, direction)) == 0 {
		return true
	}
	for _, item := range nestedSlice(spec, direction) {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if !cniRuleIsCatchAllDeny(rule, source, direction) {
			continue
		}
		switch strings.ToLower(stringValue(rule["action"])) {
		case "deny":
			return true
		case "allow", "pass":
			return false
		}
	}
	return false
}

func calicoPolicyTypesInclude(spec map[string]any, direction string) bool {
	want := strings.ToLower(direction)
	for _, policyType := range stringSlice(spec["types"]) {
		if strings.ToLower(policyType) == want {
			return true
		}
	}
	return false
}

func cniRuleIsCatchAllDeny(rule map[string]any, source, direction string) bool {
	if len(rule) == 0 {
		return true
	}
	ignored := map[string]struct{}{"action": {}, "description": {}, "metadata": {}, "name": {}}
	for key, value := range rule {
		if _, ok := ignored[key]; ok {
			continue
		}
		if cniRuleFieldConstrainDeny(key, value, source, direction) {
			return false
		}
	}
	return true
}

// cniPolicyAllowsAll reports whether a Calico or Cilium policy admits all
// traffic in a direction. A Calico policy does when its first rule without
// match criteria is an Allow, since Calico applies the first rule that
// matches. A Cilium policy does when an allow rule admits every peer and no
// catch-all deny rule overrides it, since Cilium deny rules take precedence.
func cniPolicyAllowsAll(spec map[string]any, source, direction string) bool {
	if source == "cilium" {
		for _, item := range nestedSlice(spec, direction+"Deny") {
			if rule, ok := item.(map[string]any); ok && cniRuleIsCatchAllDeny(rule, source, direction) {
				return false
			}
		}
		for _, item := range nestedSlice(spec, direction) {
			if rule, ok := item.(map[string]any); ok && ciliumAllowRuleAllowsAll(rule, direction) {
				return true
			}
		}
		return false
	}
	for _, item := range nestedSlice(spec, direction) {
		rule, ok := item.(map[string]any)
		if !ok || !cniRuleIsCatchAllDeny(rule, source, direction) {
			continue
		}
		switch strings.ToLower(stringValue(rule["action"])) {
		case "allow":
			return true
		case "deny", "pass":
			return false
		}
	}
	return false
}

// ciliumAllowRuleAllowsAll reports whether a Cilium allow rule admits every
// peer on every port: its entities include all, or world (every address
// outside the cluster, the same as 0.0.0.0/0); or its CIDR or CIDRSet peers
// together hold every IPv4 or every IPv6 address (see ciliumRuleCIDRsAllowAll);
// and no port, ICMP, requires or authentication clause narrows it. An empty
// rule ({}) admits nothing: it only puts the endpoint into default deny.
func ciliumAllowRuleAllowsAll(rule map[string]any, direction string) bool {
	prefix := "from"
	if direction == "egress" {
		prefix = "to"
	}
	allEntities := slices.ContainsFunc(stringSlice(rule[prefix+"Entities"]), func(entity string) bool {
		return entity == "all" || entity == "world"
	})
	if !allEntities && !ciliumRuleCIDRsAllowAll(rule, prefix) {
		return false
	}
	for _, field := range []string{"toPorts", "icmps", "fromRequires", "toRequires", "authentication"} {
		if !fieldIsEmpty(rule[field]) {
			return false
		}
	}
	return true
}

// ciliumRuleCIDRsAllowAll reports whether a rule's <prefix>CIDR and
// <prefix>CIDRSet entries together hold every IPv4 or every IPv6 address. As
// with a NetworkPolicy ipBlock, a CIDRSet's except entries apply only to its
// own cidr: they block some destinations and admit the rest, and only a
// CIDRSet whose excepts take out all of its cidr admits nothing.
func ciliumRuleCIDRsAllowAll(rule map[string]any, prefix string) bool {
	admitted := slices.Clone(stringSlice(rule[prefix+"CIDR"]))
	for _, item := range nestedSlice(rule, prefix+"CIDRSet") {
		set, ok := item.(map[string]any)
		if !ok {
			continue
		}
		cidr := stringValue(set["cidr"])
		if cidr == "" {
			// A CIDRSet that names a CiliumCIDRGroup instead of a cidr is
			// left out; its prefixes are not read here.
			continue
		}
		block, _ := netx.ParseAddressSet([]string{cidr}, netx.ParseOptions{})
		except, _ := netx.ParseAddressSet(stringSlice(set["except"]), netx.ParseOptions{})
		if block.Subtract(except).IsEmpty() {
			continue
		}
		admitted = append(admitted, cidr)
	}
	return networksContainAllAddresses(admitted, false)
}

func cniRuleFieldConstrainDeny(key string, value any, source, direction string) bool {
	switch key {
	case "protocol", "notProtocol", "ipVersion", "icmp", "http", "ports", "notPorts", "source", "destination",
		"srcSelector", "dstSelector", "selector", "namespaceSelector", "serviceAccountSelector",
		"nets", "notNets", "toPorts", "fromPorts", "toEndpoints", "fromEndpoints", "toCIDR", "fromCIDR",
		"toCIDRSet", "fromCIDRSet", "toFQDNs", "toServices", "fromRequires", "toRequires":
		return !fieldIsEmpty(value)
	case "toEntities", "fromEntities":
		// Only the entity all denies every peer. world is only the
		// addresses outside the cluster, so a deny of world leaves the
		// cluster's endpoints, hosts and nodes open.
		values := stringSlice(value)
		return len(values) > 0 && !slices.Contains(values, "all")
	default:
		return !fieldIsEmpty(value)
	}
}

func networkPolicyCoverageRawArgsWithSources(id, namespace, policyRef string, selector map[string]any, interfaces, nativePolicies, adminPolicies, multiPolicies, calicoPolicies, ciliumPolicies []string, defaultDenyIngress, defaultDenyEgress, adminDefaultDenyIngress, adminDefaultDenyEgress, secondaryIngress, secondaryEgress bool, gaps []string) map[string]*llx.RawData {
	args := networkPolicyCoverageRawArgs(id, namespace, policyRef, selector, nativePolicies, defaultDenyIngress, defaultDenyEgress, gaps)
	args["interfaces"] = stringArrayData(interfaces)
	args["adminNetworkPolicies"] = stringArrayData(adminPolicies)
	args["multiNetworkPolicies"] = stringArrayData(multiPolicies)
	args["calicoPolicies"] = stringArrayData(calicoPolicies)
	args["ciliumPolicies"] = stringArrayData(ciliumPolicies)
	args["adminDefaultDenyIngress"] = llx.BoolData(adminDefaultDenyIngress)
	args["adminDefaultDenyEgress"] = llx.BoolData(adminDefaultDenyEgress)
	args["secondaryInterfaceIngressCovered"] = llx.BoolData(secondaryIngress)
	args["secondaryInterfaceEgressCovered"] = llx.BoolData(secondaryEgress)
	return args
}

func primaryInterfaceCoverageArgsFromPods(pods []any, policyCoverage []map[string]*llx.RawData, namespaceLabels, serviceAccountLabels map[string]map[string]string) []map[string]*llx.RawData {
	out := []map[string]*llx.RawData{}
	for _, item := range pods {
		podResource, ok := item.(*mqlK8sPod)
		if !ok {
			continue
		}
		pod, err := podResource.getPod()
		if err != nil {
			continue
		}
		args := primaryInterfaceCoverageArgsForPodWithSelectorContext(pod, policyCoverage, namespaceLabels, serviceAccountLabels)
		qualifyManifestID(podResource.MqlRuntime, pod, args)
		out = append(out, args)
	}
	return out
}

func primaryInterfaceCoverageArgsForPod(pod *corev1.Pod, policyCoverage []map[string]*llx.RawData) map[string]*llx.RawData {
	return primaryInterfaceCoverageArgsForPodWithNamespaceLabels(pod, policyCoverage, nil)
}

func primaryInterfaceCoverageArgsForPodWithNamespaceLabels(pod *corev1.Pod, policyCoverage []map[string]*llx.RawData, namespaceLabels map[string]map[string]string) map[string]*llx.RawData {
	return primaryInterfaceCoverageArgsForPodWithSelectorContext(pod, policyCoverage, namespaceLabels, nil)
}

func primaryInterfaceCoverageArgsForPodWithSelectorContext(pod *corev1.Pod, policyCoverage []map[string]*llx.RawData, namespaceLabels, serviceAccountLabels map[string]map[string]string) map[string]*llx.RawData {
	if pod == nil {
		return nil
	}
	defaultDenyIngress := false
	defaultDenyEgress := false
	adminDefaultDenyIngress := false
	adminDefaultDenyEgress := false
	unsafeIngress := false
	unsafeEgress := false
	policyRefs := []string{}
	nativePolicies := []string{}
	adminPolicies := []string{}
	calicoPolicies := []string{}
	ciliumPolicies := []string{}
	for _, policy := range policyCoverage {
		if !primaryPolicyCoversPodWithServiceAccount(policy, pod, namespaceLabels[pod.Namespace], serviceAccountLabels[podServiceAccountKey(pod)]) {
			continue
		}
		// policyRef is itself a comma-joined list, so it has to be split before
		// dedup: sortedUniqueStrings compares whole strings, and "a,b" and "b"
		// are distinct to it even though b is already covered.
		policyRefs = append(policyRefs, splitPolicyRefs(rawStringData(policy, "policyRef"))...)
		nativePolicies = append(nativePolicies, rawStringArrayData(policy, "nativeNetworkPolicies")...)
		adminPolicies = append(adminPolicies, rawStringArrayData(policy, "adminNetworkPolicies")...)
		calicoPolicies = append(calicoPolicies, rawStringArrayData(policy, "calicoPolicies")...)
		ciliumPolicies = append(ciliumPolicies, rawStringArrayData(policy, "ciliumPolicies")...)
		defaultDenyIngress = defaultDenyIngress || rawBoolData(policy, "defaultDenyIngress")
		defaultDenyEgress = defaultDenyEgress || rawBoolData(policy, "defaultDenyEgress")
		adminDefaultDenyIngress = adminDefaultDenyIngress || rawBoolData(policy, "adminDefaultDenyIngress")
		adminDefaultDenyEgress = adminDefaultDenyEgress || rawBoolData(policy, "adminDefaultDenyEgress")
		unsafeIngress = unsafeIngress || coverageGapMarksDirectionUnsafe(policy, "primary", "ingress")
		unsafeEgress = unsafeEgress || coverageGapMarksDirectionUnsafe(policy, "primary", "egress")
	}
	if unsafeIngress {
		defaultDenyIngress = false
	}
	if unsafeEgress {
		defaultDenyEgress = false
	}

	gaps := []string{}
	// NetworkPolicy is enforced on the pod network namespace, so it does not
	// apply to a host-network pod whatever selector matched it. Reporting such
	// a pod as default-denied contradicts k8s.pod.escapesNetworkPolicy and
	// hides the gap that matters most.
	if pod.Spec.HostNetwork {
		defaultDenyIngress = false
		defaultDenyEgress = false
		gaps = append(gaps, "pod "+pod.Namespace+"/"+pod.Name+" uses host networking, which NetworkPolicy does not cover")
	}
	if !defaultDenyIngress {
		gaps = append(gaps, "primary ingress is not default-deny for pod "+pod.Namespace+"/"+pod.Name)
	}
	if !defaultDenyEgress {
		gaps = append(gaps, "primary egress is not default-deny for pod "+pod.Namespace+"/"+pod.Name)
	}
	args := networkPolicyCoverageRawArgsWithSources(
		primaryInterfaceCoverageID(pod.Namespace, pod.Name),
		pod.Namespace,
		strings.Join(sortedUniqueStrings(policyRefs), ","),
		podLabelSelectorArgs(pod.Labels),
		[]string{"primary"},
		sortedUniqueStrings(nativePolicies),
		sortedUniqueStrings(adminPolicies),
		nil,
		sortedUniqueStrings(calicoPolicies),
		sortedUniqueStrings(ciliumPolicies),
		defaultDenyIngress,
		defaultDenyEgress,
		adminDefaultDenyIngress,
		adminDefaultDenyEgress,
		false,
		false,
		gaps,
	)
	args["workloadRef"] = llx.StringData(networkSourceRef("Pod", pod.Namespace, pod.Name))
	return args
}

func primaryPolicyCoversPod(policy map[string]*llx.RawData, pod *corev1.Pod, namespaceLabels map[string]string) bool {
	return primaryPolicyCoversPodWithServiceAccount(policy, pod, namespaceLabels, nil)
}

func primaryPolicyCoversPodWithServiceAccount(policy map[string]*llx.RawData, pod *corev1.Pod, namespaceLabels, serviceAccountLabels map[string]string) bool {
	if pod == nil {
		return false
	}
	namespace := rawStringData(policy, "namespace")
	if namespace != "" && namespace != pod.Namespace {
		return false
	}
	if !contains(rawStringArrayData(policy, "interfaces"), "primary") {
		return false
	}
	if len(rawStringArrayData(policy, "ciliumPolicies")) > 0 {
		return ciliumSelectorMatchesPod(rawMapData(policy, "podSelector"), pod, namespaceLabels)
	}
	return selectorOrSubjectMatchesPod(rawMapData(policy, "podSelector"), pod, namespaceLabels, serviceAccountLabels)
}

// Labels Cilium adds to every pod endpoint, all with the k8s source. Cilium
// strips any pod label under ciliumLabelPrefix before adding them, so a pod
// can't claim another namespace.
const (
	ciliumLabelPrefix               = "io.cilium.k8s"
	ciliumPodNamespaceLabel         = "io.kubernetes.pod.namespace"
	ciliumNamespaceLabelsPrefix     = ciliumLabelPrefix + ".namespace.labels."
	ciliumPolicyServiceAccountLabel = ciliumLabelPrefix + ".policy.serviceaccount"
)

// ciliumSelectorMatchesPod reports whether a Cilium endpointSelector selects
// a pod. Cilium selector keys aren't plain pod labels: they can carry a
// source prefix (k8s:app, any:app) and name labels Cilium synthesizes for the
// endpoint (k8s:io.kubernetes.pod.namespace). The selector keys and the pod
// labels are both brought into Cilium's form before matching. The cluster
// name label (io.cilium.k8s.policy.cluster) isn't known here and stays absent.
func ciliumSelectorMatchesPod(selector map[string]any, pod *corev1.Pod, namespaceLabels map[string]string) bool {
	if pod == nil {
		return false
	}
	normalized, ok := normalizeCiliumSelector(selector)
	if !ok {
		return false
	}
	return selectorMatchesPodLabels(normalized, ciliumEndpointLabels(pod, namespaceLabels))
}

// ciliumEndpointLabels returns the k8s-source labels Cilium gives a pod's
// endpoint: the pod labels without Cilium-owned keys, the pod namespace, the
// namespace labels under io.cilium.k8s.namespace.labels, and the service
// account.
func ciliumEndpointLabels(pod *corev1.Pod, namespaceLabels map[string]string) map[string]string {
	out := make(map[string]string, len(pod.Labels)+len(namespaceLabels)+2)
	for k, v := range pod.Labels {
		if strings.HasPrefix(k, ciliumLabelPrefix) {
			continue
		}
		out[k] = v
	}
	for k, v := range namespaceLabels {
		out[ciliumNamespaceLabelsPrefix+k] = v
	}
	if pod.Namespace != "" {
		// The API server sets kubernetes.io/metadata.name on every namespace;
		// a namespace from a manifest may not carry it.
		out[ciliumNamespaceLabelsPrefix+corev1.LabelMetadataName] = pod.Namespace
	}
	out[ciliumPodNamespaceLabel] = pod.Namespace
	serviceAccount := pod.Spec.ServiceAccountName
	if serviceAccount == "" {
		// The API server sets this on admission; manifests often omit it.
		serviceAccount = "default"
	}
	out[ciliumPolicyServiceAccountLabel] = serviceAccount
	return out
}

// normalizeCiliumSelector rewrites a Cilium endpoint selector into a plain
// label selector over ciliumEndpointLabels. The k8s: and any: source prefixes
// are stripped, since every label of a pod endpoint has the k8s source. A key
// of any other source (reserved:host, $host, cidr:...) names a label no pod
// endpoint carries: an In or Exists on it, or a matchLabels entry, selects no
// pod (ok is false), and a NotIn or DoesNotExist on it always holds and is
// dropped. matchLabels become In expressions so that k8s:app and app in one
// selector are both required instead of one overwriting the other.
func normalizeCiliumSelector(selector map[string]any) (normalized map[string]any, ok bool) {
	if len(selector) == 0 || !selectorHasLabelSelectorFields(selector) {
		return selector, true
	}
	expressions := []any{}
	matchLabels := nestedMap(selector, "matchLabels")
	for _, key := range slices.Sorted(maps.Keys(matchLabels)) {
		podKey, isPodKey := ciliumSelectorKey(key)
		if !isPodKey {
			return nil, false
		}
		expressions = append(expressions, map[string]any{
			"key":      podKey,
			"operator": string(metav1.LabelSelectorOpIn),
			"values":   []any{matchLabels[key]},
		})
	}
	for _, item := range nestedSlice(selector, "matchExpressions") {
		expression, isMap := item.(map[string]any)
		if !isMap {
			expressions = append(expressions, item)
			continue
		}
		podKey, isPodKey := ciliumSelectorKey(stringValue(expression["key"]))
		if !isPodKey {
			switch metav1.LabelSelectorOperator(stringValue(expression["operator"])) {
			case metav1.LabelSelectorOpNotIn, metav1.LabelSelectorOpDoesNotExist:
				continue
			default:
				return nil, false
			}
		}
		rewritten := maps.Clone(expression)
		rewritten["key"] = podKey
		expressions = append(expressions, rewritten)
	}
	return map[string]any{"matchExpressions": expressions}, true
}

// ciliumSelectorKey returns the pod endpoint label a Cilium selector key
// names, and false when the key has a source other than k8s or any, or the
// $ short form of the reserved source.
func ciliumSelectorKey(key string) (string, bool) {
	if strings.HasPrefix(key, "$") {
		return "", false
	}
	source, rest, hasSource := strings.Cut(key, ":")
	if !hasSource {
		return key, true
	}
	if source == "k8s" || source == "any" {
		return rest, true
	}
	return "", false
}

const (
	multusNetworksAnnotation      = "k8s.v1.cni.cncf.io/networks"
	multusNetworkStatusAnnotation = "k8s.v1.cni.cncf.io/network-status"
)

type secondaryInterfaceAttachment struct {
	network       string
	name          string
	interfaceName string
}

func secondaryInterfaceCoverageArgsFromPods(pods []any, policyCoverage []map[string]*llx.RawData) []map[string]*llx.RawData {
	out := []map[string]*llx.RawData{}
	for _, item := range pods {
		podResource, ok := item.(*mqlK8sPod)
		if !ok {
			continue
		}
		pod, err := podResource.getPod()
		if err != nil {
			continue
		}
		for _, args := range secondaryInterfaceCoverageArgsForPod(pod, policyCoverage) {
			qualifyManifestID(podResource.MqlRuntime, pod, args)
			out = append(out, args)
		}
	}
	return out
}

func secondaryInterfaceCoverageArgsForPod(pod *corev1.Pod, policyCoverage []map[string]*llx.RawData) []map[string]*llx.RawData {
	if pod == nil {
		return nil
	}
	attachments := secondaryInterfaceAttachments(pod)
	out := make([]map[string]*llx.RawData, 0, len(attachments))
	for _, attachment := range attachments {
		ingressCovered := false
		egressCovered := false
		unsafeIngress := false
		unsafeEgress := false
		policyRefs := []string{}
		multiPolicies := []string{}
		calicoPolicies := []string{}
		ciliumPolicies := []string{}
		for _, policy := range policyCoverage {
			if !secondaryPolicyCoversAttachment(policy, pod, attachment) {
				continue
			}
			policyRefs = append(policyRefs, splitPolicyRefs(rawStringData(policy, "policyRef"))...)
			multiPolicies = append(multiPolicies, rawStringArrayData(policy, "multiNetworkPolicies")...)
			calicoPolicies = append(calicoPolicies, rawStringArrayData(policy, "calicoPolicies")...)
			ciliumPolicies = append(ciliumPolicies, rawStringArrayData(policy, "ciliumPolicies")...)
			ingressCovered = ingressCovered || rawBoolData(policy, "secondaryInterfaceIngressCovered")
			egressCovered = egressCovered || rawBoolData(policy, "secondaryInterfaceEgressCovered")
			unsafeIngress = unsafeIngress || coverageGapMarksDirectionUnsafe(policy, "secondary", "ingress")
			unsafeEgress = unsafeEgress || coverageGapMarksDirectionUnsafe(policy, "secondary", "egress")
		}
		if unsafeIngress {
			ingressCovered = false
		}
		if unsafeEgress {
			egressCovered = false
		}

		gaps := []string{}
		if !ingressCovered {
			gaps = append(gaps, "secondary ingress is not covered for network attachment "+attachment.network)
		}
		if !egressCovered {
			gaps = append(gaps, "secondary egress is not covered for network attachment "+attachment.network)
		}
		interfaces := []string{"secondary", attachment.network, attachment.name, attachment.interfaceName}
		args := networkPolicyCoverageRawArgsWithSources(
			fmt.Sprintf("secondary-interface:%s:%s:%s", pod.Namespace, pod.Name, shortHashString(attachment.network+"\x00"+attachment.interfaceName)),
			pod.Namespace,
			strings.Join(sortedUniqueStrings(policyRefs), ","),
			podLabelSelectorArgs(pod.Labels),
			interfaces,
			nil,
			nil,
			sortedUniqueStrings(multiPolicies),
			sortedUniqueStrings(calicoPolicies),
			sortedUniqueStrings(ciliumPolicies),
			false,
			false,
			false,
			false,
			ingressCovered,
			egressCovered,
			gaps,
		)
		args["workloadRef"] = llx.StringData(networkSourceRef("Pod", pod.Namespace, pod.Name))
		out = append(out, args)
	}
	return out
}

func secondaryPolicyCoversAttachment(policy map[string]*llx.RawData, pod *corev1.Pod, attachment secondaryInterfaceAttachment) bool {
	if pod == nil {
		return false
	}
	namespace := rawStringData(policy, "namespace")
	if namespace != "" && namespace != pod.Namespace {
		return false
	}
	interfaces := rawStringArrayData(policy, "interfaces")
	if !contains(interfaces, "secondary") {
		return false
	}
	if !secondaryPolicyInterfacesMatchAttachment(interfaces, attachment) {
		return false
	}
	return selectorMatchesPodLabels(rawMapData(policy, "podSelector"), pod.Labels)
}

func secondaryPolicyInterfacesMatchAttachment(interfaces []string, attachment secondaryInterfaceAttachment) bool {
	specificInterfaces := []string{}
	for _, item := range interfaces {
		if item == "secondary" {
			continue
		}
		specificInterfaces = append(specificInterfaces, item)
	}
	if len(specificInterfaces) == 0 {
		return true
	}
	for _, item := range specificInterfaces {
		if secondaryInterfaceTokenMatchesAttachment(item, attachment) {
			return true
		}
	}
	return false
}

func secondaryInterfaceTokenMatchesAttachment(token string, attachment secondaryInterfaceAttachment) bool {
	token = strings.TrimSpace(token)
	if token == "" {
		return false
	}
	if strings.Contains(token, "/") {
		return token == attachment.network
	}
	switch token {
	case attachment.name, attachment.interfaceName:
		return true
	default:
		return false
	}
}

func selectorMatchesPodLabels(selector map[string]any, podLabels map[string]string) bool {
	if len(selector) == 0 {
		return true
	}
	if !selectorHasLabelSelectorFields(selector) {
		return false
	}
	if selectorIsEmpty(selector) {
		return true
	}
	raw, err := json.Marshal(selector)
	if err != nil {
		return false
	}
	labelSelector := metav1.LabelSelector{}
	if err := json.Unmarshal(raw, &labelSelector); err != nil {
		return false
	}
	compiled, err := metav1.LabelSelectorAsSelector(&labelSelector)
	if err != nil {
		return false
	}
	return compiled.Matches(labels.Set(podLabels))
}

func selectorOrSubjectMatchesPod(selector map[string]any, pod *corev1.Pod, namespaceLabels, serviceAccountLabels map[string]string) bool {
	if len(selector) == 0 {
		return true
	}
	if pod == nil {
		return false
	}
	if adminNetworkPolicySubjectLooksLikeSelector(selector) {
		return adminNetworkPolicySubjectMatchesPod(selector, pod.Labels, namespaceLabels)
	}
	if cniPolicySelectorLooksLikeSelector(selector) {
		return cniPolicySelectorMatchesPod(selector, pod, namespaceLabels, serviceAccountLabels)
	}
	return selectorMatchesPodLabels(selector, pod.Labels)
}

func adminNetworkPolicySubjectLooksLikeSelector(subject map[string]any) bool {
	for _, field := range []string{"namespaces", "pods"} {
		if _, ok := subject[field]; ok {
			return true
		}
	}
	return false
}

func cniPolicySelectorLooksLikeSelector(selector map[string]any) bool {
	for _, field := range []string{"selector", "namespaceSelector", "serviceAccountSelector"} {
		if _, ok := selector[field]; ok {
			return true
		}
	}
	return false
}

func cniPolicySelectorMatchesPod(selector map[string]any, pod *corev1.Pod, namespaceLabels, serviceAccountLabels map[string]string) bool {
	podSelector := stringValue(selector["selector"])
	if podSelector != "" && !calicoSelectorMatchesLabels(podSelector, labelsWithNamespace(pod.Labels, pod.Namespace)) {
		return false
	}
	namespaceSelector := stringValue(selector["namespaceSelector"])
	if namespaceSelector != "" && !calicoSelectorMatchesLabels(namespaceSelector, labelsWithNamespace(namespaceLabels, pod.Namespace)) {
		return false
	}
	serviceAccountSelector := stringValue(selector["serviceAccountSelector"])
	if serviceAccountSelector != "" && !calicoSelectorMatchesLabels(serviceAccountSelector, serviceAccountLabels) {
		return false
	}
	return true
}

func serviceAccountLabelsByPodKey(items []any) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, item := range items {
		serviceAccount, ok := item.(*mqlK8sServiceaccount)
		if !ok || serviceAccount.obj == nil {
			continue
		}
		out[namespacedNameKey(serviceAccount.obj.Namespace, serviceAccount.obj.Name)] = serviceAccount.obj.Labels
	}
	return out
}

func podServiceAccountKey(pod *corev1.Pod) string {
	if pod == nil {
		return ""
	}
	name := pod.Spec.ServiceAccountName
	if name == "" {
		name = "default"
	}
	return namespacedNameKey(pod.Namespace, name)
}

func namespacedNameKey(namespace, name string) string {
	return namespace + "/" + name
}

func labelsWithNamespace(in map[string]string, namespace string) map[string]string {
	out := make(map[string]string, len(in)+1)
	maps.Copy(out, in)
	if namespace != "" {
		out["projectcalico.org/namespace"] = namespace
	}
	return out
}

func calicoSelectorMatchesLabels(selector string, values map[string]string) bool {
	return evalCalicoSelector(strings.TrimSpace(selector), values)
}

func evalCalicoSelector(expr string, values map[string]string) bool {
	expr = trimCalicoSelectorParens(strings.TrimSpace(expr))
	if expr == "" || expr == "all()" {
		return true
	}
	if expr == "global()" {
		return false
	}
	if parts := splitCalicoSelector(expr, "||"); len(parts) > 1 {
		for _, part := range parts {
			if evalCalicoSelector(part, values) {
				return true
			}
		}
		return false
	}
	if parts := splitCalicoSelector(expr, "&&"); len(parts) > 1 {
		for _, part := range parts {
			if !evalCalicoSelector(part, values) {
				return false
			}
		}
		return true
	}
	if strings.HasPrefix(expr, "!") && !strings.HasPrefix(expr, "!=") {
		return !evalCalicoSelector(strings.TrimSpace(strings.TrimPrefix(expr, "!")), values)
	}
	return evalCalicoSelectorTerm(expr, values)
}

func evalCalicoSelectorTerm(expr string, values map[string]string) bool {
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(expr, "has(") && strings.HasSuffix(expr, ")") {
		key := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(expr, "has("), ")"))
		_, ok := values[key]
		return ok
	}
	if strings.HasPrefix(expr, "!has(") && strings.HasSuffix(expr, ")") {
		key := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(expr, "!has("), ")"))
		_, ok := values[key]
		return !ok
	}
	if key, rawValues, ok := splitCalicoSetExpression(expr, " not in "); ok {
		return !contains(parseCalicoSetValues(rawValues), values[strings.TrimSpace(key)])
	}
	if key, rawValues, ok := splitCalicoSetExpression(expr, " in "); ok {
		return contains(parseCalicoSetValues(rawValues), values[strings.TrimSpace(key)])
	}
	if key, rawValue, ok := splitCalicoComparison(expr, "!="); ok {
		return values[strings.TrimSpace(key)] != trimCalicoSelectorValue(rawValue)
	}
	if key, rawValue, ok := splitCalicoComparison(expr, "=="); ok {
		return values[strings.TrimSpace(key)] == trimCalicoSelectorValue(rawValue)
	}
	return false
}

func splitCalicoComparison(expr, op string) (string, string, bool) {
	before, after, ok := strings.Cut(expr, op)
	if !ok {
		return "", "", false
	}
	return before, after, true
}

func splitCalicoSetExpression(expr, op string) (string, string, bool) {
	before, after, ok := strings.Cut(expr, op)
	if !ok {
		return "", "", false
	}
	return before, after, true
}

func parseCalicoSetValues(raw string) []string {
	raw = strings.TrimSpace(raw)
	raw = strings.TrimPrefix(raw, "{")
	raw = strings.TrimSuffix(raw, "}")
	parts := splitCalicoSelector(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		value := trimCalicoSelectorValue(part)
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

func trimCalicoSelectorValue(value string) string {
	value = strings.TrimSpace(value)
	value = strings.Trim(value, `'"`)
	return value
}

func trimCalicoSelectorParens(expr string) string {
	for strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") && calicoSelectorOuterParensWrap(expr) {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	return expr
}

func calicoSelectorOuterParensWrap(expr string) bool {
	depth := 0
	inSingleQuote := false
	inDoubleQuote := false
	for i, r := range expr {
		switch r {
		case '\'':
			if !inDoubleQuote {
				inSingleQuote = !inSingleQuote
			}
		case '"':
			if !inSingleQuote {
				inDoubleQuote = !inDoubleQuote
			}
		case '(':
			if !inSingleQuote && !inDoubleQuote {
				depth++
			}
		case ')':
			if !inSingleQuote && !inDoubleQuote {
				depth--
				if depth == 0 && i != len(expr)-1 {
					return false
				}
			}
		}
	}
	return depth == 0
}

func splitCalicoSelector(expr, sep string) []string {
	parts := []string{}
	start := 0
	parenDepth := 0
	braceDepth := 0
	inSingleQuote := false
	inDoubleQuote := false
	for i := 0; i <= len(expr)-len(sep); i++ {
		switch expr[i] {
		case '\'':
			if !inDoubleQuote {
				inSingleQuote = !inSingleQuote
			}
		case '"':
			if !inSingleQuote {
				inDoubleQuote = !inDoubleQuote
			}
		case '(':
			if !inSingleQuote && !inDoubleQuote {
				parenDepth++
			}
		case ')':
			if !inSingleQuote && !inDoubleQuote && parenDepth > 0 {
				parenDepth--
			}
		case '{':
			if !inSingleQuote && !inDoubleQuote {
				braceDepth++
			}
		case '}':
			if !inSingleQuote && !inDoubleQuote && braceDepth > 0 {
				braceDepth--
			}
		}
		if inSingleQuote || inDoubleQuote || parenDepth != 0 || braceDepth != 0 {
			continue
		}
		if strings.HasPrefix(expr[i:], sep) {
			parts = append(parts, strings.TrimSpace(expr[start:i]))
			start = i + len(sep)
			i = start - 1
		}
	}
	if len(parts) == 0 {
		return []string{expr}
	}
	parts = append(parts, strings.TrimSpace(expr[start:]))
	return parts
}

// adminNetworkPolicySubjectMatchesPod reports whether an AdminNetworkPolicy or
// BaselineAdminNetworkPolicy subject selects a pod. The subject sets exactly
// one of namespaces (a namespace label selector) or pods, which holds a
// namespaceSelector and a podSelector that must both match.
func adminNetworkPolicySubjectMatchesPod(subject map[string]any, podLabels, namespaceLabels map[string]string) bool {
	if namespaceSelector := nestedMap(subject, "namespaces"); namespaceSelector != nil {
		if !selectorMatchesPodLabels(namespaceSelector, namespaceLabels) {
			return false
		}
	}
	if pods := nestedMap(subject, "pods"); pods != nil {
		return selectorMatchesPodLabels(nestedMap(pods, "namespaceSelector"), namespaceLabels) &&
			selectorMatchesPodLabels(nestedMap(pods, "podSelector"), podLabels)
	}
	return true
}

func selectorHasLabelSelectorFields(selector map[string]any) bool {
	_, hasMatchLabels := selector["matchLabels"]
	_, hasMatchExpressions := selector["matchExpressions"]
	return hasMatchLabels || hasMatchExpressions
}

func coverageGapMarksDirectionUnsafe(policy map[string]*llx.RawData, scope, direction string) bool {
	sources := []string{scope}
	if scope == "primary" {
		// Calico, Cilium and AdminNetworkPolicy apply to the primary
		// interface. A missing catch-all deny in an AdminNetworkPolicy does
		// not open a direction: only a catch-all Allow overrides NetworkPolicy.
		sources = append(sources, "calico", "cilium", "admin network policy")
	}
	for _, item := range rawStringArrayData(policy, "coverageGaps") {
		gap := strings.ToLower(item)
		for _, source := range sources {
			if strings.Contains(gap, source+" "+direction+" allows all traffic") {
				return true
			}
		}
	}
	return false
}

func podLabelSelectorArgs(podLabels map[string]string) map[string]any {
	if len(podLabels) == 0 {
		return map[string]any{}
	}
	matchLabels := map[string]any{}
	for key, value := range podLabels {
		matchLabels[key] = value
	}
	return map[string]any{"matchLabels": matchLabels}
}

func secondaryInterfaceAttachments(pod *corev1.Pod) []secondaryInterfaceAttachment {
	if pod == nil {
		return nil
	}
	annotations := pod.GetAnnotations()
	attachments := []secondaryInterfaceAttachment{}
	attachments = append(attachments, parseNetworkSelectionAnnotation(annotations[multusNetworksAnnotation], pod.Namespace)...)
	attachments = append(attachments, parseNetworkStatusAnnotation(annotations[multusNetworkStatusAnnotation], pod.Namespace)...)
	return sortedUniqueSecondaryAttachments(attachments)
}

func parseNetworkSelectionAnnotation(value, defaultNamespace string) []secondaryInterfaceAttachment {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if strings.HasPrefix(value, "[") || strings.HasPrefix(value, "{") {
		if attachments := parseNetworkSelectionJSON(value, defaultNamespace); len(attachments) > 0 {
			return attachments
		}
	}
	out := []secondaryInterfaceAttachment{}
	for item := range strings.SplitSeq(value, ",") {
		if attachment, ok := newSecondaryInterfaceAttachment(item, "", "", defaultNamespace); ok {
			out = append(out, attachment)
		}
	}
	return out
}

func parseNetworkSelectionJSON(value, defaultNamespace string) []secondaryInterfaceAttachment {
	items := []map[string]any{}
	if err := json.Unmarshal([]byte(value), &items); err != nil {
		item := map[string]any{}
		if err := json.Unmarshal([]byte(value), &item); err != nil {
			return nil
		}
		items = append(items, item)
	}
	out := []secondaryInterfaceAttachment{}
	for _, item := range items {
		name := firstNonEmptyString(item, "name", "network", "networkName")
		namespace := firstNonEmptyString(item, "namespace")
		interfaceName := firstNonEmptyString(item, "interface", "interfaceName")
		if attachment, ok := newSecondaryInterfaceAttachment(name, namespace, interfaceName, defaultNamespace); ok {
			out = append(out, attachment)
		}
	}
	return out
}

func parseNetworkStatusAnnotation(value, defaultNamespace string) []secondaryInterfaceAttachment {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	items := []map[string]any{}
	if err := json.Unmarshal([]byte(value), &items); err != nil {
		return nil
	}
	out := []secondaryInterfaceAttachment{}
	for _, item := range items {
		if boolValue(item["default"]) {
			continue
		}
		name := firstNonEmptyString(item, "name", "network", "networkName")
		interfaceName := firstNonEmptyString(item, "interface", "interfaceName")
		if attachment, ok := newSecondaryInterfaceAttachment(name, "", interfaceName, defaultNamespace); ok {
			out = append(out, attachment)
		}
	}
	return out
}

func newSecondaryInterfaceAttachment(networkName, networkNamespace, interfaceName, defaultNamespace string) (secondaryInterfaceAttachment, bool) {
	networkName = strings.TrimSpace(networkName)
	networkNamespace = strings.TrimSpace(networkNamespace)
	interfaceName = strings.TrimSpace(interfaceName)
	if before, after, found := strings.Cut(networkName, "@"); found {
		networkName = strings.TrimSpace(before)
		if interfaceName == "" {
			interfaceName = strings.TrimSpace(after)
		}
	}
	if networkName == "" {
		return secondaryInterfaceAttachment{}, false
	}
	if strings.Contains(networkName, "/") {
		parts := strings.SplitN(networkName, "/", 2)
		networkNamespace = strings.TrimSpace(parts[0])
		networkName = strings.TrimSpace(parts[1])
	}
	if networkNamespace == "" {
		networkNamespace = defaultNamespace
	}
	network := networkName
	if networkNamespace != "" {
		network = networkNamespace + "/" + networkName
	}
	return secondaryInterfaceAttachment{
		network:       network,
		name:          networkName,
		interfaceName: interfaceName,
	}, true
}

func sortedUniqueSecondaryAttachments(in []secondaryInterfaceAttachment) []secondaryInterfaceAttachment {
	seen := map[string]secondaryInterfaceAttachment{}
	hasNamedInterface := map[string]bool{}
	for _, attachment := range in {
		if attachment.network != "" && attachment.interfaceName != "" {
			hasNamedInterface[attachment.network] = true
		}
	}
	keys := []string{}
	for _, attachment := range in {
		if attachment.network == "" {
			continue
		}
		if attachment.interfaceName == "" && hasNamedInterface[attachment.network] {
			continue
		}
		key := attachment.network + "\x00" + attachment.interfaceName
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = attachment
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]secondaryInterfaceAttachment, 0, len(keys))
	for _, key := range keys {
		out = append(out, seen[key])
	}
	return out
}

func firstNonEmptyString(in map[string]any, keys ...string) string {
	for _, key := range keys {
		if value := stringValue(in[key]); value != "" {
			return value
		}
	}
	return ""
}

func rawStringData(args map[string]*llx.RawData, key string) string {
	if args == nil || args[key] == nil {
		return ""
	}
	return stringValue(args[key].Value)
}

func rawStringArrayData(args map[string]*llx.RawData, key string) []string {
	if args == nil || args[key] == nil {
		return nil
	}
	return stringSlice(args[key].Value)
}

func rawBoolData(args map[string]*llx.RawData, key string) bool {
	if args == nil || args[key] == nil {
		return false
	}
	if value, ok := args[key].Value.(bool); ok {
		return value
	}
	return false
}

func rawMapData(args map[string]*llx.RawData, key string) map[string]any {
	if args == nil || args[key] == nil {
		return nil
	}
	if value, ok := args[key].Value.(map[string]any); ok {
		return value
	}
	return nil
}

func namespaceLabelsByName(items []any) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, item := range items {
		ns, ok := item.(*mqlK8sNamespace)
		if !ok || ns.obj == nil {
			continue
		}
		out[ns.obj.GetName()] = ns.obj.GetLabels()
	}
	return out
}

type networkExposureInput struct {
	id                     string
	sourceKind             string
	sourceRef              string
	namespace              string
	name                   string
	addresses              []string
	ports                  []any
	protocols              []string
	internetExposed        bool
	exposureUnknown        bool // internetExposed could not be determined
	exposureReason         string
	networkClassifications []string
	metadataClassification string
	owner                  string
	vrf                    string
	network                string
	routes                 []string
	policyCoverage         []string
	confidence             string
}

func networkExposureArgs(in networkExposureInput) map[string]*llx.RawData {
	internetExposed := llx.BoolData(in.internetExposed)
	if in.exposureUnknown {
		internetExposed = llx.NilData
	}
	return map[string]*llx.RawData{
		"__id":                   llx.StringData(in.id),
		"sourceKind":             llx.StringData(in.sourceKind),
		"sourceRef":              llx.StringData(in.sourceRef),
		"namespace":              llx.StringData(in.namespace),
		"name":                   llx.StringData(in.name),
		"addresses":              stringArrayData(in.addresses),
		"ports":                  llx.ArrayData(in.ports, types.Dict),
		"protocols":              stringArrayData(in.protocols),
		"internetExposed":        internetExposed,
		"exposureReason":         llx.StringData(in.exposureReason),
		"networkClassifications": stringArrayData(in.networkClassifications),
		"metadataClassification": llx.StringData(in.metadataClassification),
		"owner":                  llx.StringData(in.owner),
		"vrf":                    llx.StringData(in.vrf),
		"network":                llx.StringData(in.network),
		"routes":                 stringArrayData(in.routes),
		"policyCoverage":         stringArrayData(in.policyCoverage),
		"confidence":             llx.StringData(in.confidence),
	}
}

func egressRouteArgs(in egressRouteInput) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                   llx.StringData(in.id),
		"sourceRef":              llx.StringData(in.sourceRef),
		"vrf":                    llx.StringData(in.vrf),
		"network":                llx.StringData(in.network),
		"destinations":           stringArrayData(in.destinations),
		"cidrs":                  stringArrayData(in.cidrs),
		"publicCidrs":            stringArrayData(in.publicCidrs),
		"nat":                    llx.BoolData(in.nat),
		"nodeStatuses":           stringArrayData(in.nodeStatuses),
		"bgpPeerings":            stringArrayData(in.bgpPeerings),
		"classification":         llx.StringData(in.classification),
		"metadataClassification": llx.StringData(in.metadataClassification),
		"owner":                  llx.StringData(in.owner),
		"confidence":             llx.StringData(in.confidence),
	}
}

func egressNatArgs(in egressNatInput) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                   llx.StringData(in.id),
		"sourceRef":              llx.StringData(in.sourceRef),
		"vrf":                    llx.StringData(in.vrf),
		"network":                llx.StringData(in.network),
		"addresses":              stringArrayData(in.addresses),
		"cidrs":                  stringArrayData(in.cidrs),
		"publicCidrs":            stringArrayData(in.publicCidrs),
		"nodeStatuses":           stringArrayData(in.nodeStatuses),
		"classification":         llx.StringData(in.classification),
		"metadataClassification": llx.StringData(in.metadataClassification),
		"owner":                  llx.StringData(in.owner),
	}
}

func networkExposureInputWithMetadata(obj metav1.Object, in networkExposureInput) networkExposureInput {
	if obj == nil {
		return in
	}
	in.metadataClassification = metadataValue(obj.GetAnnotations(), obj.GetLabels(), "network.mondoo.com/classification", "mondoo.com/classification")
	in.owner = metadataValue(obj.GetAnnotations(), obj.GetLabels(), "mondoo.com/owner", "network.mondoo.com/owner")
	return in
}

func networkExposureInputWithObjectMetadata(u *unstructured.Unstructured, in networkExposureInput) networkExposureInput {
	if u == nil {
		return in
	}
	in.metadataClassification = objectMetadataValue(u, "network.mondoo.com/classification", "mondoo.com/classification")
	in.owner = objectMetadataValue(u, "mondoo.com/owner", "network.mondoo.com/owner")
	return in
}

func newEgressRouteInput(in egressRouteInput, settings networkInventorySettings) egressRouteInput {
	in.cidrs = sortedUniqueStrings(in.cidrs)
	in.destinations = sortedUniqueStrings(append(in.destinations, in.cidrs...))
	in.publicCidrs = publicCIDRs(in.cidrs, settings)
	if in.classification == "" {
		in.classification = egressClassification(in.cidrs, settings)
	}
	if in.confidence == "" {
		in.confidence = "medium"
	}
	return in
}

func newEgressNatInput(in egressNatInput, settings networkInventorySettings) egressNatInput {
	in.cidrs = sortedUniqueStrings(in.cidrs)
	in.addresses = sortedUniqueStrings(in.addresses)
	in.publicCidrs = publicCIDRs(in.cidrs, settings)
	if in.classification == "" {
		in.classification = egressClassification(in.cidrs, settings)
	}
	return in
}

func egressRouteInputWithObjectMetadata(u *unstructured.Unstructured, in egressRouteInput) egressRouteInput {
	in.metadataClassification = objectMetadataValue(u, "network.mondoo.com/classification", "mondoo.com/classification")
	in.owner = objectMetadataValue(u, "mondoo.com/owner", "network.mondoo.com/owner")
	return in
}

func egressNatInputWithObjectMetadata(u *unstructured.Unstructured, in egressNatInput) egressNatInput {
	in.metadataClassification = objectMetadataValue(u, "network.mondoo.com/classification", "mondoo.com/classification")
	in.owner = objectMetadataValue(u, "mondoo.com/owner", "network.mondoo.com/owner")
	return in
}

func objectMetadataValue(u *unstructured.Unstructured, keys ...string) string {
	if u == nil {
		return ""
	}
	return metadataValue(u.GetAnnotations(), u.GetLabels(), keys...)
}

func metadataValue(annotations map[string]string, labels map[string]string, keys ...string) string {
	for _, source := range []map[string]string{annotations, labels} {
		for _, key := range keys {
			if value := strings.TrimSpace(source[key]); value != "" {
				return value
			}
		}
	}
	return ""
}

// qualifyManifestID keeps a resource derived from obj apart from the one
// derived from another object of the manifest with the same kind, namespace and
// name.
func qualifyManifestID(runtime *plugin.Runtime, obj any, args map[string]*llx.RawData) {
	if suffix := manifestIDSuffix(runtime, obj); suffix != "" {
		args["__id"] = llx.StringData(args["__id"].Value.(string) + suffix)
	}
}

// createNetworkExposures creates the exposures derived from obj.
func createNetworkExposures(runtime *plugin.Runtime, obj any, args []map[string]*llx.RawData) ([]any, error) {
	out := make([]any, 0, len(args))
	for _, item := range args {
		qualifyManifestID(runtime, obj, item)
		exposure, err := CreateResource(runtime, "k8s.networkExposure", item)
		if err != nil {
			return nil, err
		}
		out = append(out, exposure)
	}
	return out, nil
}

func serviceExposureAddresses(svc *corev1.Service) []string {
	return sortedUniqueStrings(append(serviceLoadBalancerAddresses(svc), svc.Spec.ExternalIPs...))
}

// serviceLoadBalancerAddresses is the load balancer's published status
// addresses plus the requested spec.loadBalancerIP, without spec.externalIPs.
func serviceLoadBalancerAddresses(svc *corev1.Service) []string {
	addresses := []string{}
	for _, ingress := range svc.Status.LoadBalancer.Ingress {
		addresses = append(addresses, ingress.IP, ingress.Hostname)
	}
	if svc.Spec.LoadBalancerIP != "" {
		addresses = append(addresses, svc.Spec.LoadBalancerIP)
	}
	return sortedUniqueStrings(addresses)
}

// serviceStatusHasUnambiguousPublicAddress reports whether the load balancer
// published an address that is internet-facing on its own evidence, whatever
// the annotations requested.
func serviceStatusHasUnambiguousPublicAddress(svc *corev1.Service) bool {
	for _, ingress := range svc.Status.LoadBalancer.Ingress {
		if addressIsUnambiguouslyPublic(ingress.IP) || addressIsUnambiguouslyPublic(ingress.Hostname) {
			return true
		}
	}
	return false
}

// ingressStatusHasUnambiguousPublicAddress is serviceStatusHasUnambiguousPublicAddress
// for an Ingress's published status addresses.
func ingressStatusHasUnambiguousPublicAddress(ing *networkingv1.Ingress) bool {
	for _, ingress := range ing.Status.LoadBalancer.Ingress {
		if addressIsUnambiguouslyPublic(ingress.IP) || addressIsUnambiguouslyPublic(ingress.Hostname) {
			return true
		}
	}
	return false
}

func ingressExposureAddresses(ing *networkingv1.Ingress) []string {
	return sortedUniqueStrings(append(ingressStatusAddresses(ing), ingressSpecHostnames(ing)...))
}

func gatewayExposureAddresses(gw *gatewayv1.Gateway) []string {
	addresses := []string{}
	for _, address := range gw.Status.Addresses {
		addresses = append(addresses, string(address.Value))
	}
	for _, address := range gw.Spec.Addresses {
		addresses = append(addresses, string(address.Value))
	}
	return sortedUniqueStrings(addresses)
}

func ingressStatusAddresses(ing *networkingv1.Ingress) []string {
	addresses := []string{}
	for _, ingress := range ing.Status.LoadBalancer.Ingress {
		addresses = append(addresses, ingress.IP, ingress.Hostname)
	}
	return sortedUniqueStrings(addresses)
}

func ingressSpecHostnames(ing *networkingv1.Ingress) []string {
	hostnames := []string{}
	for _, rule := range ing.Spec.Rules {
		hostnames = append(hostnames, rule.Host)
	}
	for _, tls := range ing.Spec.TLS {
		hostnames = append(hostnames, tls.Hosts...)
	}
	return sortedUniqueStrings(hostnames)
}

func gatewayRouteProtocols(kind string) []string {
	switch kind {
	case "HTTPRoute":
		return []string{"HTTP"}
	case "GRPCRoute":
		return []string{"GRPC"}
	case "TLSRoute":
		return []string{"TLS"}
	case "TCPRoute":
		return []string{"TCP"}
	case "UDPRoute":
		return []string{"UDP"}
	default:
		return nil
	}
}

func gatewayRouteParentRefs(routeNamespace string, refs []any) []string {
	out := []string{}
	for _, item := range refs {
		ref, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if refString := gatewayRouteParentRefString(routeNamespace, ref); refString != "" {
			out = append(out, refString)
		}
	}
	return sortedUniqueStrings(out)
}

func gatewayRouteParentRefString(routeNamespace string, ref map[string]any) string {
	name := stringValue(ref["name"])
	if name == "" {
		return ""
	}
	kind := stringValue(ref["kind"])
	if kind == "" {
		kind = "Gateway"
	}
	namespace := stringValue(ref["namespace"])
	if namespace == "" {
		namespace = routeNamespace
	}
	refString := networkSourceRef(kind, namespace, name)
	if sectionName := stringValue(ref["sectionName"]); sectionName != "" {
		refString += "#section/" + sectionName
	}
	if port, ok := int64Value(ref["port"]); ok {
		refString += fmt.Sprintf("#port/%d", port)
	}
	return refString
}

func gatewayRouteParentAddresses(parentRefs []string, gatewayContexts map[string]networkExposureContext) []string {
	out := []string{}
	for _, ref := range parentRefs {
		baseRef, _, _ := strings.Cut(ref, "#")
		ctx, ok := gatewayContexts[baseRef]
		if !ok {
			continue
		}
		out = append(out, ctx.addresses...)
	}
	return sortedUniqueStrings(out)
}

func gatewayRouteExposureReason(routeHostnames, parentRefs []string, gatewayContexts map[string]networkExposureContext, classifications []string, internetExposed bool) string {
	if internetExposed {
		if len(routeHostnames) > 0 {
			return "gatewayRoutePublicHostname"
		}
		return "gatewayRoutePublicParent"
	}
	for _, ref := range parentRefs {
		baseRef, _, _ := strings.Cut(ref, "#")
		if ctx, ok := gatewayContexts[baseRef]; ok && len(ctx.addresses) > 0 {
			return "gatewayRoutePrivateParent"
		}
	}
	if len(routeHostnames) > 0 {
		if contains(classifications, "internet") || contains(classifications, "hostname") {
			return "gatewayRoutePrivateParent"
		}
		return "gatewayRouteInternalHostname"
	}
	return "gatewayRouteNoHostname"
}

func gatewayRouteParentExposure(parentRefs []string, gatewayContexts map[string]networkExposureContext) (bool, bool) {
	observed := false
	internetExposed := false
	for _, ref := range parentRefs {
		baseRef, _, _ := strings.Cut(ref, "#")
		ctx, ok := gatewayContexts[baseRef]
		if !ok {
			continue
		}
		observed = true
		internetExposed = internetExposed || ctx.internetExposed || contains(ctx.classifications, "internet")
	}
	return observed, internetExposed
}

func gatewayRoutePortDicts(spec map[string]any) []any {
	out := []any{}
	for _, item := range nestedSlice(spec, "parentRefs") {
		ref, ok := item.(map[string]any)
		if !ok {
			continue
		}
		port, ok := int64Value(ref["port"])
		if !ok {
			continue
		}
		out = append(out, map[string]any{
			"port":     port,
			"protocol": "Gateway",
			"source":   "parentRef",
		})
	}
	for _, item := range nestedSlice(spec, "rules") {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		for _, backendRef := range nestedSlice(rule, "backendRefs") {
			ref, ok := backendRef.(map[string]any)
			if !ok {
				continue
			}
			port, ok := int64Value(ref["port"])
			if !ok {
				continue
			}
			out = append(out, map[string]any{
				"port":     port,
				"protocol": "Service",
				"source":   "backendRef",
			})
		}
	}
	return out
}

func gatewayRouteAccepted(u *unstructured.Unstructured) (bool, bool) {
	parents := gatewayRouteParentRefs(u.GetNamespace(), nestedSlice(nestedMap(u.Object, "spec"), "parentRefs"))
	accepted, observed := gatewayRouteAcceptedParentRefs(u, parents)
	return len(accepted) > 0, observed
}

func gatewayRouteAcceptedParentRefs(u *unstructured.Unstructured, specParentRefs []string) (map[string]struct{}, bool) {
	status := nestedMap(u.Object, "status")
	parents := nestedSlice(status, "parents")
	if len(parents) == 0 {
		return nil, false
	}

	specRefs := stringSet(specParentRefs)
	observed := false
	accepted := map[string]struct{}{}
	for _, item := range parents {
		parent, ok := item.(map[string]any)
		if !ok {
			continue
		}
		ref := gatewayRouteParentRefString(u.GetNamespace(), nestedMap(parent, "parentRef"))
		baseRef, _, _ := strings.Cut(ref, "#")
		for _, conditionItem := range nestedSlice(parent, "conditions") {
			condition, ok := conditionItem.(map[string]any)
			if !ok || stringValue(condition["type"]) != "Accepted" {
				continue
			}
			observed = true
			if strings.EqualFold(stringValue(condition["status"]), "True") {
				if _, ok := specRefs[ref]; ok {
					accepted[ref] = struct{}{}
				} else if _, ok := specRefs[baseRef]; ok {
					accepted[baseRef] = struct{}{}
				}
			}
		}
	}
	return accepted, observed
}

func filterAcceptedGatewayRouteParentRefs(parentRefs []string, accepted map[string]struct{}) []string {
	out := []string{}
	for _, ref := range parentRefs {
		if _, ok := accepted[ref]; ok {
			out = append(out, ref)
			continue
		}
		if _, ok := accepted[strings.Split(ref, "#")[0]]; ok {
			out = append(out, ref)
		}
	}
	return sortedUniqueStrings(out)
}

func hbnPortDicts(spec map[string]any) []any {
	out := []any{}
	for _, value := range collectNetworkValues(spec, []string{"port", "ports", "targetPort", "targetPorts"}) {
		if values, ok := value.([]any); ok {
			for _, nested := range values {
				out = appendHBNPortDict(out, nested)
			}
			continue
		}
		out = appendHBNPortDict(out, value)
	}
	return out
}

func appendHBNPortDict(out []any, value any) []any {
	if port, ok := int64Value(value); ok {
		return append(out, map[string]any{"port": port})
	}
	for _, portString := range stringSlice(value) {
		if port, ok := parseInt64(portString); ok {
			out = append(out, map[string]any{"port": port})
		}
	}
	return out
}

func servicePortDicts(ports []corev1.ServicePort) []any {
	out := make([]any, 0, len(ports))
	for _, port := range ports {
		entry := map[string]any{
			"name":       port.Name,
			"port":       int64(port.Port),
			"targetPort": serviceTargetPort(port),
			"nodePort":   int64(port.NodePort),
			"protocol":   serviceProtocol(port),
		}
		if port.AppProtocol != nil {
			entry["appProtocol"] = *port.AppProtocol
		}
		out = append(out, entry)
	}
	return out
}

func ingressPortDicts(ing *networkingv1.Ingress) []any {
	ports := []any{map[string]any{"port": int64(80), "protocol": "HTTP"}}
	if len(ing.Spec.TLS) > 0 {
		ports = append(ports, map[string]any{"port": int64(443), "protocol": "HTTPS"})
	}
	return ports
}

func gatewayPortDicts(gw *gatewayv1.Gateway) []any {
	ports := make([]any, 0, len(gw.Spec.Listeners))
	for _, listener := range gw.Spec.Listeners {
		ports = append(ports, map[string]any{
			"name":     string(listener.Name),
			"port":     int64(listener.Port),
			"protocol": string(listener.Protocol),
			"hostname": stringPtrValue(listener.Hostname),
		})
	}
	return ports
}

func serviceProtocols(ports []corev1.ServicePort) []string {
	out := make([]string, 0, len(ports))
	for _, port := range ports {
		out = append(out, serviceProtocol(port))
	}
	return sortedUniqueStrings(out)
}

// serviceProtocol returns the protocol of a Service port, TCP when the port
// names none. The API server fills in that default, a manifest does not.
func serviceProtocol(port corev1.ServicePort) string {
	if port.Protocol == "" {
		return string(corev1.ProtocolTCP)
	}
	return string(port.Protocol)
}

// serviceTargetPort returns the pod port a Service port forwards to, the
// Service port itself when none is set. The API server fills in that default, a
// manifest does not.
func serviceTargetPort(port corev1.ServicePort) string {
	if port.TargetPort.Type == intstr.Int && port.TargetPort.IntVal == 0 {
		return strconv.Itoa(int(port.Port))
	}
	return port.TargetPort.String()
}

func ingressProtocols(ing *networkingv1.Ingress) []string {
	protocols := []string{"HTTP"}
	if len(ing.Spec.TLS) > 0 {
		protocols = append(protocols, "HTTPS")
	}
	return sortedUniqueStrings(protocols)
}

func gatewayProtocols(gw *gatewayv1.Gateway) []string {
	out := make([]string, 0, len(gw.Spec.Listeners))
	for _, listener := range gw.Spec.Listeners {
		out = append(out, string(listener.Protocol))
	}
	return sortedUniqueStrings(out)
}

func effectiveNetworkPolicyTypes(policy *networkingv1.NetworkPolicy) []string {
	if len(policy.Spec.PolicyTypes) > 0 {
		out := make([]string, 0, len(policy.Spec.PolicyTypes))
		for _, policyType := range policy.Spec.PolicyTypes {
			out = append(out, string(policyType))
		}
		return sortedUniqueStrings(out)
	}

	out := []string{string(networkingv1.PolicyTypeIngress)}
	if len(policy.Spec.Egress) > 0 {
		out = append(out, string(networkingv1.PolicyTypeEgress))
	}
	return out
}

func networkPolicyIngressAllowsAll(rules []networkingv1.NetworkPolicyIngressRule) bool {
	for _, rule := range rules {
		if len(rule.Ports) == 0 && networkPolicyPeersAllowAll(rule.From) {
			return true
		}
	}
	return false
}

func networkPolicyEgressAllowsAll(rules []networkingv1.NetworkPolicyEgressRule) bool {
	for _, rule := range rules {
		if len(rule.Ports) == 0 && networkPolicyPeersAllowAll(rule.To) {
			return true
		}
	}
	return false
}

// networkPolicyPeersAllowAll reports whether a rule's peers admit every
// address: no peers at all, or ipBlocks that together hold every IPv4 or every
// IPv6 address (see ipBlocksAllowAll).
func networkPolicyPeersAllowAll(peers []networkingv1.NetworkPolicyPeer) bool {
	if len(peers) == 0 {
		return true
	}
	var cidrs, excepts []string
	for _, peer := range peers {
		if peer.IPBlock == nil {
			continue
		}
		cidrs = append(cidrs, peer.IPBlock.CIDR)
		excepts = append(excepts, peer.IPBlock.Except...)
	}
	return ipBlocksAllowAll(cidrs, excepts)
}

// ipBlocksAllowAll reports whether ipBlock CIDRs hold every IPv4 or every IPv6
// address. Their except entries do not change that: 0.0.0.0/0 except
// 169.254.169.254/32 blocks one destination and admits every other, so the
// direction is not default-deny. Only excepts that themselves hold every
// address of that family leave nothing admitted in it.
func ipBlocksAllowAll(cidrs, excepts []string) bool {
	byFamily := func(in []string, v6 bool) []string {
		out := []string{}
		for _, c := range in {
			if strings.Contains(c, ":") == v6 {
				out = append(out, c)
			}
		}
		return out
	}
	for _, v6 := range []bool{false, true} {
		if networksContainAllAddresses(byFamily(cidrs, v6), false) &&
			!networksContainAllAddresses(byFamily(excepts, v6), false) {
			return true
		}
	}
	return false
}

func unstructuredNetworkPolicyRulesAllowAll(rules []any) bool {
	for _, item := range rules {
		rule, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if len(rule) == 0 {
			return true
		}
		allowAll := true
		for key, value := range rule {
			if fieldIsEmpty(value) {
				continue
			}
			if (key == "from" || key == "to") && unstructuredNetworkPolicyPeersAllowAll(value) {
				continue
			}
			allowAll = false
			break
		}
		if allowAll {
			return true
		}
	}
	return false
}

// unstructuredNetworkPolicyPeersAllowAll is networkPolicyPeersAllowAll for the
// peers of an unstructured policy such as a MultiNetworkPolicy.
func unstructuredNetworkPolicyPeersAllowAll(value any) bool {
	peers, ok := value.([]any)
	if !ok {
		return false
	}
	var cidrs, excepts []string
	for _, item := range peers {
		peer, ok := item.(map[string]any)
		if !ok {
			continue
		}
		ipBlock := nestedMap(peer, "ipBlock")
		if ipBlock == nil {
			continue
		}
		cidrs = append(cidrs, stringValue(ipBlock["cidr"]))
		excepts = append(excepts, stringSlice(ipBlock["except"])...)
	}
	return ipBlocksAllowAll(cidrs, excepts)
}

func classifyAddresses(addresses []string) []string {
	if len(addresses) == 0 {
		return []string{"internalOnly"}
	}

	out := []string{}
	for _, address := range addresses {
		out = append(out, classifyAddress(address))
	}
	return sortedUniqueStrings(out)
}

func classifyAddress(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return "unknown"
	}

	addr, err := netip.ParseAddr(address)
	if err == nil {
		if isPublicAddr(addr) {
			return "internet"
		}
		if addr.IsPrivate() {
			return "private"
		}
		return "internal"
	}

	if isInternalHostname(address) {
		return "internalHostname"
	}
	return "hostname"
}

func classifyCIDRs(cidrs []string) []string {
	out := []string{}
	for _, cidr := range cidrs {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			continue
		}
		if prefixContainsPublicAddress(prefix) {
			out = append(out, "publicSourceRange")
		} else {
			out = append(out, "restrictedSourceRange")
		}
	}
	return sortedUniqueStrings(out)
}

func isPublicAddr(addr netip.Addr) bool {
	return addr.IsValid() &&
		addr.IsGlobalUnicast() &&
		!isNonPublicAddr(addr)
}

func isNonPublicAddr(addr netip.Addr) bool {
	for _, prefix := range nonPublicAddressPrefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func prefixContainsPublicAddress(prefix netip.Prefix) bool {
	prefix = prefix.Masked()
	if !prefix.Addr().IsValid() {
		return false
	}
	return !prefixWhollyContainedBy(prefix, nonPublicAddressPrefixes)
}

func prefixWhollyContainedBy(prefix netip.Prefix, containers []netip.Prefix) bool {
	prefix = prefix.Masked()
	for _, container := range containers {
		container = container.Masked()
		if container.Addr().Is4() != prefix.Addr().Is4() {
			continue
		}
		if container.Bits() <= prefix.Bits() && container.Contains(prefix.Addr()) {
			return true
		}
	}
	return false
}

func prefixWhollyContainedBySet(prefix netip.Prefix, cidrs map[string]struct{}) bool {
	containers := make([]netip.Prefix, 0, len(cidrs))
	for cidr := range cidrs {
		container, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		containers = append(containers, container)
	}
	return prefixWhollyContainedBy(prefix, containers)
}

func isInternalHostname(hostname string) bool {
	hostname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(hostname)), ".")
	if hostname == "" {
		return false
	}
	return strings.HasSuffix(hostname, ".svc") ||
		strings.HasSuffix(hostname, ".svc.cluster.local") ||
		strings.HasSuffix(hostname, ".cluster.local") ||
		strings.HasSuffix(hostname, ".local") ||
		strings.HasSuffix(hostname, ".internal") ||
		strings.Contains(hostname, ".svc.") ||
		isInternalCloudLoadBalancerHostname(hostname)
}

// isInternalCloudLoadBalancerHostname reports whether a cloud load balancer's DNS
// name identifies it as internal (reachable only inside the VPC) rather than
// internet-facing.
//
// A Service or Ingress usually publishes its load balancer as a hostname, not an
// IP, and an unrecognized hostname is otherwise classified as internet-reachable.
// That is the safe default for an arbitrary name, but it misreads AWS load
// balancer DNS: an internal Application or Classic Load Balancer is always named
// internal-<name>-<id>.<region>.elb.amazonaws.com, and AWS never applies that
// prefix to an internet-facing one, so treating the prefix as internal removes a
// large class of false positives without risking a false negative.
//
// Network Load Balancers carry no equivalent marker in their DNS name, so an
// internal NLB is not detectable here; those are classified from the load
// balancer scheme annotation instead (see hasInternalLoadBalancerAnnotation).
func isInternalCloudLoadBalancerHostname(hostname string) bool {
	return strings.HasPrefix(hostname, "internal-") &&
		strings.HasSuffix(hostname, ".amazonaws.com") &&
		strings.Contains(hostname, ".elb.")
}

// addressIsUnambiguouslyPublic reports whether a published load balancer
// address is internet-facing on its own evidence, so that no internal-scheme
// annotation can outweigh it: a public IP literal, or an AWS Classic or
// Application Load Balancer DNS name without the internal- prefix.
//
// AWS names Classic and Application Load Balancers
// <name>-<id>.<region>.elb.amazonaws.com (.com.cn in the China regions) and
// prefixes every internal one with internal-. Network Load Balancers are named
// <name>-<id>.elb.<region>.amazonaws.com with no marker for an internal one,
// so an NLB name, like any non-AWS hostname, is ambiguous and returns false.
func addressIsUnambiguouslyPublic(address string) bool {
	address = strings.TrimSpace(address)
	if address == "" {
		return false
	}
	if addr, err := netip.ParseAddr(address); err == nil {
		return isPublicAddr(addr)
	}
	hostname := strings.TrimSuffix(strings.ToLower(address), ".")
	hostname = strings.TrimPrefix(hostname, "dualstack.")
	if !strings.HasSuffix(hostname, ".elb.amazonaws.com") && !strings.HasSuffix(hostname, ".elb.amazonaws.com.cn") {
		return false
	}
	return !strings.HasPrefix(hostname, "internal-")
}

// internalLoadBalancerAnnotations maps the cloud controller annotations that
// explicitly request an internal load balancer to the value that means internal.
// The AWS NLB case is the reason this exists: unlike an ALB, an internal NLB's DNS
// name is indistinguishable from an internet-facing one, so the declared scheme is
// the only signal available.
var internalLoadBalancerAnnotations = map[string]string{
	// AWS Load Balancer Controller, Ingress (ALB) and Service (NLB)
	"alb.ingress.kubernetes.io/scheme":                      "internal",
	"service.beta.kubernetes.io/aws-load-balancer-scheme":   "internal",
	"service.beta.kubernetes.io/aws-load-balancer-internal": "true",
	// Azure cloud provider
	"service.beta.kubernetes.io/azure-load-balancer-internal": "true",
	// GKE, current and legacy annotation
	"networking.gke.io/load-balancer-type": "internal",
	"cloud.google.com/load-balancer-type":  "internal",
}

// hasInternalLoadBalancerAnnotation reports whether the object explicitly requests
// an internal load balancer through a cloud controller annotation. It is a
// request that a controller may ignore (the in-tree AWS controller ignores
// aws-load-balancer-scheme, EKS and GKE ignore the Azure annotation), so callers
// let it override only a published address that is ambiguous on its own (see
// addressIsUnambiguouslyPublic).
func hasInternalLoadBalancerAnnotation(annotations map[string]string) bool {
	for key, internalValue := range internalLoadBalancerAnnotations {
		if value, ok := annotations[key]; ok {
			if strings.EqualFold(strings.TrimSpace(value), internalValue) {
				return true
			}
		}
	}
	return false
}

func filterNetworkObjectsByNamespace(runtime *plugin.Runtime, namespace string, list func(k8s *mqlK8s) *plugin.TValue[[]any]) ([]any, error) {
	obj, err := CreateResource(runtime, "k8s", nil)
	if err != nil {
		return nil, err
	}
	resources := list(obj.(*mqlK8s))
	if resources.Error != nil {
		return nil, resources.Error
	}

	out := []any{}
	for _, item := range resources.Data {
		if networkObjectVisibleInNamespace(item, namespace) {
			out = append(out, item)
		}
	}
	return out, nil
}

func networkObjectVisibleInNamespace(item any, namespace string) bool {
	ns, ok := item.(interface {
		GetNamespace() *plugin.TValue[string]
	})
	if !ok {
		return false
	}
	itemNamespace := ns.GetNamespace().Data
	return itemNamespace == namespace || itemNamespace == ""
}

func networkSourceRef(kind, namespace, name string) string {
	if namespace == "" {
		return fmt.Sprintf("%s:%s", kind, name)
	}
	return fmt.Sprintf("%s:%s:%s", kind, namespace, name)
}

func stringArrayData(in []string) *llx.RawData {
	return llx.ArrayData(stringsToAny(sortedUniqueStrings(in)), types.String)
}

func stringsToAny(in []string) []any {
	out := make([]any, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		out = append(out, v)
	}
	return out
}

// splitPolicyRefs expands a comma-joined policyRef into its members so they can
// be deduplicated individually. sortedUniqueStrings compares whole strings, so
// without this a pod matched by both a broad and a narrow policy reports the
// broad one twice.
func splitPolicyRefs(joined string) []string {
	if joined == "" {
		return nil
	}
	return strings.Split(joined, ",")
}

func sortedUniqueStrings(in []string) []string {
	seen := map[string]struct{}{}
	out := []string{}
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func contains(values []string, want string) bool {
	return slices.Contains(values, want)
}

func publicCIDRs(cidrs []string, settings networkInventorySettings) []string {
	out := []string{}
	for _, cidr := range cidrs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		if _, ok := settings.privateCIDRs[cidr]; ok {
			continue
		}
		if _, ok := settings.trustedEgressCIDRs[cidr]; ok {
			continue
		}
		if _, ok := settings.publicCIDRs[cidr]; ok {
			out = append(out, cidr)
			continue
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		if prefixWhollyContainedBySet(prefix, settings.privateCIDRs) || prefixWhollyContainedBySet(prefix, settings.trustedEgressCIDRs) {
			continue
		}
		if prefixWhollyContainedBySet(prefix, settings.publicCIDRs) || prefixContainsPublicAddress(prefix) {
			out = append(out, cidr)
		}
	}
	return sortedUniqueStrings(out)
}

func egressClassification(cidrs []string, settings networkInventorySettings) string {
	if len(cidrs) == 0 {
		return "unknown"
	}
	if len(publicCIDRs(cidrs, settings)) > 0 {
		return "publicEgress"
	}
	for _, cidr := range cidrs {
		if _, ok := settings.trustedEgressCIDRs[cidr]; ok {
			return "trustedEgress"
		}
	}
	return "privateEgress"
}

func prefixItemsCIDRs(items []any) []string {
	out := []string{}
	for _, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		out = append(out, stringValue(m["cidr"]))
	}
	return out
}

func effectiveUnstructuredPolicyTypes(spec map[string]any) []string {
	policyTypes := stringSlice(spec["policyTypes"])
	if len(policyTypes) > 0 {
		return sortedUniqueStrings(policyTypes)
	}
	out := []string{string(networkingv1.PolicyTypeIngress)}
	if len(nestedSlice(spec, "egress")) > 0 {
		out = append(out, string(networkingv1.PolicyTypeEgress))
	}
	return out
}

func selectorFromCniPolicy(spec map[string]any) map[string]any {
	for _, field := range []string{"podSelector", "endpointSelector"} {
		if selector := nestedMap(spec, field); selector != nil {
			return selector
		}
	}
	out := map[string]any{}
	for _, field := range []string{"selector", "namespaceSelector", "serviceAccountSelector"} {
		if value := stringValue(spec[field]); value != "" {
			out[field] = value
		}
	}
	if len(out) > 0 {
		return out
	}
	return map[string]any{}
}

func selectorIsEmpty(selector map[string]any) bool {
	for _, field := range []string{"matchLabels", "matchExpressions"} {
		value, ok := selector[field]
		if !ok {
			continue
		}
		switch v := value.(type) {
		case map[string]any:
			if len(v) > 0 {
				return false
			}
		case []any:
			if len(v) > 0 {
				return false
			}
		default:
			if stringValue(v) != "" {
				return false
			}
		}
	}
	return true
}

func coilEgressPoolAnnotations(spec map[string]any) []string {
	annotations := nestedMap(spec, "template", "metadata", "annotations")
	return append(
		stringSlice(annotations["cni.projectcalico.org/ipv4pools"]),
		stringSlice(annotations["cni.projectcalico.org/ipv6pools"])...,
	)
}

func revisionConfidence(u *unstructured.Unstructured) string {
	if boolValue(nestedMap(u.Object, "status")["isInvalid"]) {
		return "low"
	}
	return "medium"
}

func nodeNetworkConfigConfidence(u *unstructured.Unstructured) string {
	if strings.EqualFold(stringValue(nestedMap(u.Object, "status")["configStatus"]), "provisioned") {
		return "high"
	}
	return "medium"
}

func unstructuredSourceRef(u *unstructured.Unstructured) string {
	return networkSourceRef(u.GetKind(), u.GetNamespace(), u.GetName())
}

func nestedMap(in map[string]any, fields ...string) map[string]any {
	if len(fields) == 0 {
		return in
	}
	value, ok, _ := unstructured.NestedMap(in, fields...)
	if ok {
		return value
	}
	return nil
}

func nestedSlice(in map[string]any, fields ...string) []any {
	value, ok, _ := unstructured.NestedSlice(in, fields...)
	if ok {
		return value
	}
	return nil
}

func nestedString(in map[string]any, fields ...string) string {
	value, ok, _ := unstructured.NestedString(in, fields...)
	if ok {
		return value
	}
	return ""
}

func stringSlice(value any) []string {
	switch v := value.(type) {
	case []string:
		return sortedUniqueStrings(v)
	case []any:
		out := []string{}
		for _, item := range v {
			out = append(out, stringValue(item))
		}
		return sortedUniqueStrings(out)
	case string:
		v = strings.TrimSpace(v)
		if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
			var parsed []string
			if err := yaml.Unmarshal([]byte(v), &parsed); err == nil {
				return sortedUniqueStrings(parsed)
			}
		}
		if v == "" {
			return nil
		}
		return []string{v}
	default:
		return nil
	}
}

func stringValue(value any) string {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case *string:
		if v == nil {
			return ""
		}
		return strings.TrimSpace(*v)
	default:
		return ""
	}
}

func collectNetworkStrings(in map[string]any, keys []string) []string {
	values := collectNetworkValues(in, keys)
	out := []string{}
	for _, value := range values {
		out = append(out, stringSlice(value)...)
		if s := stringValue(value); s != "" {
			out = append(out, s)
		}
	}
	return sortedUniqueStrings(out)
}

func firstNetworkString(in map[string]any, keys []string) string {
	values := collectNetworkStrings(in, keys)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func collectNetworkValues(in map[string]any, keys []string) []any {
	if len(in) == 0 {
		return nil
	}
	want := stringSet(keys)
	out := []any{}
	var walk func(any)
	walk = func(value any) {
		switch v := value.(type) {
		case map[string]any:
			for key, nested := range v {
				if _, ok := want[key]; ok {
					out = append(out, nested)
				}
				walk(nested)
			}
		case []any:
			for _, nested := range v {
				walk(nested)
			}
		}
	}
	walk(in)
	return out
}

func int64Value(value any) (int64, bool) {
	switch v := value.(type) {
	case int:
		return int64(v), true
	case int32:
		return int64(v), true
	case int64:
		return v, true
	case float64:
		return int64(v), true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	default:
		return 0, false
	}
}

func parseInt64(value string) (int64, bool) {
	out, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	return out, err == nil
}

func boolValue(value any) bool {
	v, ok := value.(bool)
	return ok && v
}

func fieldIsEmpty(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case string:
		return strings.TrimSpace(v) == ""
	case []any:
		return len(v) == 0
	case []string:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	default:
		return false
	}
}

func stringSet(in []string) map[string]struct{} {
	out := map[string]struct{}{}
	for _, value := range in {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		out[value] = struct{}{}
	}
	return out
}

func stringPtrValue[T ~string](value *T) string {
	if value == nil {
		return ""
	}
	return string(*value)
}
