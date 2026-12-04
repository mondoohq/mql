// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// routeRefs holds the references of a Gateway API route: the parents it asks
// to attach to and the backends its rules send traffic to.
type routeRefs struct {
	// kind is the route's kind, which a ReferenceGrant names in its from list.
	kind      string
	namespace string
	parents   []gatewayv1.ParentReference
	backends  []gatewayv1.BackendObjectReference
}

func httpRouteRefs(hr *gatewayv1.HTTPRoute) routeRefs {
	if hr == nil {
		return routeRefs{}
	}
	refs := routeRefs{kind: "HTTPRoute", namespace: hr.Namespace, parents: hr.Spec.ParentRefs}
	for _, rule := range hr.Spec.Rules {
		for _, ref := range rule.BackendRefs {
			refs.backends = append(refs.backends, ref.BackendObjectReference)
		}
	}
	return refs
}

func grpcRouteRefs(gr *gatewayv1.GRPCRoute) routeRefs {
	if gr == nil {
		return routeRefs{}
	}
	refs := routeRefs{kind: "GRPCRoute", namespace: gr.Namespace, parents: gr.Spec.ParentRefs}
	for _, rule := range gr.Spec.Rules {
		for _, ref := range rule.BackendRefs {
			refs.backends = append(refs.backends, ref.BackendObjectReference)
		}
	}
	return refs
}

// unstructuredRouteRefs reads the references of a TLSRoute, TCPRoute or
// UDPRoute of the given kind. Their spec shares parentRefs and
// rules[].backendRefs with the typed routes. A spec that does not decode
// yields no references.
func unstructuredRouteRefs(kind string, u *unstructured.Unstructured) routeRefs {
	if u == nil {
		return routeRefs{}
	}
	refs := routeRefs{kind: kind, namespace: u.GetNamespace()}
	raw, ok := u.Object["spec"].(map[string]any)
	if !ok {
		return refs
	}
	var spec struct {
		ParentRefs []gatewayv1.ParentReference `json:"parentRefs"`
		Rules      []struct {
			BackendRefs []gatewayv1.BackendObjectReference `json:"backendRefs"`
		} `json:"rules"`
	}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &spec); err != nil {
		return refs
	}
	refs.parents = spec.ParentRefs
	for _, rule := range spec.Rules {
		refs.backends = append(refs.backends, rule.BackendRefs...)
	}
	return refs
}

// gatewayKeys returns the namespace/name of every Gateway the parentRefs name,
// in order and without repeats. Group defaults to gateway.networking.k8s.io,
// kind to Gateway and namespace to the route's. A parentRef to a ListenerSet
// counts for the Gateway that ListenerSet is attached to: listenerSetGateway
// returns that Gateway's key, and false when the ListenerSet does not exist or
// its Gateway does not accept it.
func (r routeRefs) gatewayKeys(listenerSetGateway func(namespace, name string) (string, bool, error)) ([]string, error) {
	out := []string{}
	for _, ref := range r.parents {
		if !parentRefGroupIsGatewayAPI(ref.Group) {
			continue
		}
		switch {
		case ref.Kind == nil || *ref.Kind == "Gateway":
			out = appendRefKey(out, r.namespace, ref.Namespace, string(ref.Name))
		case parentRefIsListenerSet(ref):
			if listenerSetGateway == nil {
				continue
			}
			key, ok, err := listenerSetGateway(parentRefNamespace(ref, r.namespace), string(ref.Name))
			if err != nil {
				return nil, err
			}
			if ok && !slices.Contains(out, key) {
				out = append(out, key)
			}
		}
	}
	return out, nil
}

// serviceKeys returns the namespace/name of every Service the backendRefs
// name, in order and without repeats. Group defaults to the core group, kind
// to Service and namespace to the route's. A Service in another namespace
// only counts when one of the ReferenceGrants allows the reference (see
// permittedServiceBackendRefs).
func (r routeRefs) serviceKeys(referenceGrants func() ([]*gatewayv1.ReferenceGrant, error)) ([]string, error) {
	refs, err := permittedServiceBackendRefs(r.kind, r.namespace, r.backends, referenceGrants)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, ref := range refs {
		out = appendRefKey(out, r.namespace, ref.Namespace, string(ref.Name))
	}
	return out, nil
}

func appendRefKey(keys []string, routeNamespace string, refNamespace *gatewayv1.Namespace, name string) []string {
	if name == "" {
		return keys
	}
	ns := routeNamespace
	if refNamespace != nil && *refNamespace != "" {
		ns = string(*refNamespace)
	}
	key := ns + "/" + name
	if slices.Contains(keys, key) {
		return keys
	}
	return append(keys, key)
}

// resolveByKeys returns the objects of a list named by keys (namespace/name),
// in key order, from an index over the list built once per scan. Keys whose
// object is not in the list are skipped.
func resolveByKeys(runtime *plugin.Runtime, indexName string, list func(*mqlK8s) *plugin.TValue[[]any], keys []string) ([]any, error) {
	out := []any{}
	if len(keys) == 0 {
		return out, nil
	}
	root, err := k8sRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := namespacedNameIndex(root, indexName, list)
	if err != nil {
		return nil, err
	}
	for _, key := range keys {
		if found := idx[key]; len(found) > 0 {
			out = append(out, found[0])
		}
	}
	return out, nil
}

// namespacedNameIndex indexes a list by namespace/name, once per scan.
func namespacedNameIndex(root *mqlK8s, indexName string, list func(*mqlK8s) *plugin.TValue[[]any]) (map[string][]any, error) {
	return cachedIndex(root, indexName, func() (map[string][]any, error) {
		items := list(root)
		if items.Error != nil {
			return nil, items.Error
		}
		return groupBy(items.Data, func(o K8sNamespacedObject) []string {
			return []string{o.GetNamespace().Data + "/" + o.GetName().Data}
		}), nil
	})
}

const (
	gatewaysIndex     = "gateways by name"
	listenerSetsIndex = "listenersets by name"
)

func listGateways(k *mqlK8s) *plugin.TValue[[]any]     { return k.GetGateways() }
func listListenerSets(k *mqlK8s) *plugin.TValue[[]any] { return k.GetListenerSets() }

func routeGateways(runtime *plugin.Runtime, refs routeRefs) ([]any, error) {
	root, err := k8sRoot(runtime)
	if err != nil {
		return nil, err
	}
	ctx := clusterGatewayAttachmentContext(root)
	keys, err := refs.gatewayKeys(func(namespace, name string) (string, bool, error) {
		return clusterListenerSetGateway(root, ctx, namespace, name)
	})
	if err != nil {
		return nil, err
	}
	return resolveByKeys(runtime, gatewaysIndex, listGateways, keys)
}

// clusterListenerSetGateway returns the namespace/name of the scanned Gateway
// the named ListenerSet is attached to, and false when the ListenerSet or its
// Gateway is not in the scan or the Gateway does not accept the ListenerSet.
func clusterListenerSetGateway(root *mqlK8s, ctx gatewayAttachmentContext, namespace, name string) (string, bool, error) {
	ls, err := lookupListenerSet(ctx, namespace, name)
	if err != nil || ls == nil {
		return "", false, err
	}
	gwNamespace, gwName, ok := listenerSetParentGateway(ls)
	if !ok {
		return "", false, nil
	}
	key := gwNamespace + "/" + gwName
	idx, err := namespacedNameIndex(root, gatewaysIndex, listGateways)
	if err != nil {
		return "", false, err
	}
	for _, x := range idx[key] {
		gw, ok := x.(*mqlK8sGateway)
		if !ok || gw.obj == nil {
			continue
		}
		attached, err := listenerSetAttachesTo(ls, gw.obj, ctx)
		if err != nil || !attached {
			return "", false, err
		}
		return key, true, nil
	}
	return "", false, nil
}

func routeBackendServices(runtime *plugin.Runtime, refs routeRefs) ([]any, error) {
	root, err := k8sRoot(runtime)
	if err != nil {
		return nil, err
	}
	keys, err := refs.serviceKeys(clusterGatewayAttachmentContext(root).referenceGrants)
	if err != nil {
		return nil, err
	}
	return resolveByKeys(runtime, "services by name", func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetServices() }, keys)
}

func (k *mqlK8sHttproute) gateways() ([]any, error) {
	return routeGateways(k.MqlRuntime, httpRouteRefs(k.obj))
}

func (k *mqlK8sHttproute) backendServices() ([]any, error) {
	return routeBackendServices(k.MqlRuntime, httpRouteRefs(k.obj))
}

func (k *mqlK8sGrpcroute) gateways() ([]any, error) {
	return routeGateways(k.MqlRuntime, grpcRouteRefs(k.obj))
}

func (k *mqlK8sGrpcroute) backendServices() ([]any, error) {
	return routeBackendServices(k.MqlRuntime, grpcRouteRefs(k.obj))
}

func (k *mqlK8sTlsroute) gateways() ([]any, error) {
	return routeGateways(k.MqlRuntime, unstructuredRouteRefs("TLSRoute", k.obj))
}

func (k *mqlK8sTlsroute) backendServices() ([]any, error) {
	return routeBackendServices(k.MqlRuntime, unstructuredRouteRefs("TLSRoute", k.obj))
}

func (k *mqlK8sTcproute) gateways() ([]any, error) {
	return routeGateways(k.MqlRuntime, unstructuredRouteRefs("TCPRoute", k.obj))
}

func (k *mqlK8sTcproute) backendServices() ([]any, error) {
	return routeBackendServices(k.MqlRuntime, unstructuredRouteRefs("TCPRoute", k.obj))
}

func (k *mqlK8sUdproute) gateways() ([]any, error) {
	return routeGateways(k.MqlRuntime, unstructuredRouteRefs("UDPRoute", k.obj))
}

func (k *mqlK8sUdproute) backendServices() ([]any, error) {
	return routeBackendServices(k.MqlRuntime, unstructuredRouteRefs("UDPRoute", k.obj))
}
