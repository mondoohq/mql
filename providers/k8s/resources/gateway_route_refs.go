// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// routeRefs holds the references of a Gateway API route: the parents it asks
// to attach to and the backends its rules send traffic to.
type routeRefs struct {
	namespace string
	parents   []gatewayv1.ParentReference
	backends  []gatewayv1.BackendObjectReference
}

func httpRouteRefs(hr *gatewayv1.HTTPRoute) routeRefs {
	if hr == nil {
		return routeRefs{}
	}
	refs := routeRefs{namespace: hr.Namespace, parents: hr.Spec.ParentRefs}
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
	refs := routeRefs{namespace: gr.Namespace, parents: gr.Spec.ParentRefs}
	for _, rule := range gr.Spec.Rules {
		for _, ref := range rule.BackendRefs {
			refs.backends = append(refs.backends, ref.BackendObjectReference)
		}
	}
	return refs
}

// unstructuredRouteRefs reads the references of a TLSRoute, TCPRoute or
// UDPRoute. Their spec shares parentRefs and rules[].backendRefs with the
// typed routes. A spec that does not decode yields no references.
func unstructuredRouteRefs(u *unstructured.Unstructured) routeRefs {
	if u == nil {
		return routeRefs{}
	}
	refs := routeRefs{namespace: u.GetNamespace()}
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
// kind to Gateway and namespace to the route's.
func (r routeRefs) gatewayKeys() []string {
	out := []string{}
	for _, ref := range r.parents {
		if ref.Group != nil && *ref.Group != "" && string(*ref.Group) != gatewayv1.GroupName {
			continue
		}
		if ref.Kind != nil && *ref.Kind != "Gateway" {
			continue
		}
		out = appendRefKey(out, r.namespace, ref.Namespace, string(ref.Name))
	}
	return out
}

// serviceKeys returns the namespace/name of every Service the backendRefs
// name, in order and without repeats. Group defaults to the core group, kind
// to Service and namespace to the route's.
func (r routeRefs) serviceKeys() []string {
	out := []string{}
	for _, ref := range r.backends {
		if ref.Group != nil && *ref.Group != "" {
			continue
		}
		if ref.Kind != nil && *ref.Kind != "Service" {
			continue
		}
		out = appendRefKey(out, r.namespace, ref.Namespace, string(ref.Name))
	}
	return out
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
	for _, k := range keys {
		if k == key {
			return keys
		}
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
	idx, err := cachedIndex(root, indexName, func() (map[string][]any, error) {
		items := list(root)
		if items.Error != nil {
			return nil, items.Error
		}
		return groupBy(items.Data, func(o K8sNamespacedObject) []string {
			return []string{o.GetNamespace().Data + "/" + o.GetName().Data}
		}), nil
	})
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

func routeGateways(runtime *plugin.Runtime, refs routeRefs) ([]any, error) {
	return resolveByKeys(runtime, "gateways by name", func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetGateways() }, refs.gatewayKeys())
}

func routeBackendServices(runtime *plugin.Runtime, refs routeRefs) ([]any, error) {
	return resolveByKeys(runtime, "services by name", func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetServices() }, refs.serviceKeys())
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
	return routeGateways(k.MqlRuntime, unstructuredRouteRefs(k.obj))
}

func (k *mqlK8sTlsroute) backendServices() ([]any, error) {
	return routeBackendServices(k.MqlRuntime, unstructuredRouteRefs(k.obj))
}

func (k *mqlK8sTcproute) gateways() ([]any, error) {
	return routeGateways(k.MqlRuntime, unstructuredRouteRefs(k.obj))
}

func (k *mqlK8sTcproute) backendServices() ([]any, error) {
	return routeBackendServices(k.MqlRuntime, unstructuredRouteRefs(k.obj))
}

func (k *mqlK8sUdproute) gateways() ([]any, error) {
	return routeGateways(k.MqlRuntime, unstructuredRouteRefs(k.obj))
}

func (k *mqlK8sUdproute) backendServices() ([]any, error) {
	return routeBackendServices(k.MqlRuntime, unstructuredRouteRefs(k.obj))
}
