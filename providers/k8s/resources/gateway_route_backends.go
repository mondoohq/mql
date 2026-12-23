// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"k8s.io/apimachinery/pkg/runtime"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// gatewayRouteExposurePods returns the pods behind a Gateway API route
// exposure: the pods of the Services the route's backendRefs point at. A
// backendRef into another namespace only counts when a ReferenceGrant there
// allows it.
func gatewayRouteExposurePods(cluster *mqlK8s, kind, namespace, name, exposureID string) ([]any, error) {
	keys := map[serviceKey]struct{}{}
	if err := gatewayRouteBackendServiceKeys(cluster, kind, namespace, name, exposureID, keys); err != nil {
		return nil, err
	}
	return podsForServiceKeys(cluster, keys)
}

// gatewayRouteBackendServiceKeys adds to keys the Services that the route's
// backend references point at, skipping cross-namespace references no
// ReferenceGrant allows. A route the cluster doesn't list adds none.
func gatewayRouteBackendServiceKeys(cluster *mqlK8s, kind, namespace, name, exposureID string, keys map[serviceKey]struct{}) error {
	obj, err := findGatewayRouteObject(cluster, kind, namespace, name, exposureID)
	if err != nil || obj == nil {
		return err
	}
	refs, err := permittedServiceBackendRefs(kind, namespace, gatewayRouteBackendRefs(obj), clusterGatewayAttachmentContext(cluster).referenceGrants)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		addBackendServiceKey(keys, ref, namespace)
	}
	return nil
}

// findGatewayRouteObject returns the route's object as a JSON-shaped map, or
// nil when the cluster has no such route. exposureID is the id of the exposure
// derived from the route.
func findGatewayRouteObject(cluster *mqlK8s, kind, namespace, name, exposureID string) (map[string]any, error) {
	switch kind {
	case "HTTPRoute":
		routes := cluster.GetHttpRoutes()
		if routes.Error != nil {
			return nil, routes.Error
		}
		named := itemsNamed(routes.Data, func(r *mqlK8sHttproute) bool {
			return r.obj != nil && r.obj.Namespace == namespace && r.obj.Name == name
		})
		if r, ok := derivedFrom(exposureID, named); ok {
			return runtime.DefaultUnstructuredConverter.ToUnstructured(r.obj)
		}
	case "GRPCRoute":
		routes := cluster.GetGrpcRoutes()
		if routes.Error != nil {
			return nil, routes.Error
		}
		named := itemsNamed(routes.Data, func(r *mqlK8sGrpcroute) bool {
			return r.obj != nil && r.obj.Namespace == namespace && r.obj.Name == name
		})
		if r, ok := derivedFrom(exposureID, named); ok {
			return runtime.DefaultUnstructuredConverter.ToUnstructured(r.obj)
		}
	case "TLSRoute":
		routes := cluster.GetTlsRoutes()
		if routes.Error != nil {
			return nil, routes.Error
		}
		named := itemsNamed(routes.Data, func(r *mqlK8sTlsroute) bool {
			return r.obj != nil && r.obj.GetNamespace() == namespace && r.obj.GetName() == name
		})
		if r, ok := derivedFrom(exposureID, named); ok {
			return r.obj.Object, nil
		}
	case "TCPRoute":
		routes := cluster.GetTcpRoutes()
		if routes.Error != nil {
			return nil, routes.Error
		}
		named := itemsNamed(routes.Data, func(r *mqlK8sTcproute) bool {
			return r.obj != nil && r.obj.GetNamespace() == namespace && r.obj.GetName() == name
		})
		if r, ok := derivedFrom(exposureID, named); ok {
			return r.obj.Object, nil
		}
	case "UDPRoute":
		routes := cluster.GetUdpRoutes()
		if routes.Error != nil {
			return nil, routes.Error
		}
		named := itemsNamed(routes.Data, func(r *mqlK8sUdproute) bool {
			return r.obj != nil && r.obj.GetNamespace() == namespace && r.obj.GetName() == name
		})
		if r, ok := derivedFrom(exposureID, named); ok {
			return r.obj.Object, nil
		}
	}
	return nil, nil
}

// gatewayRouteBackendRefs returns the backendRefs of every rule of a route.
// All Gateway API route kinds share the spec.rules[].backendRefs[] shape.
func gatewayRouteBackendRefs(obj map[string]any) []gatewayv1.BackendObjectReference {
	var spec struct {
		Rules []struct {
			BackendRefs []gatewayv1.BackendObjectReference `json:"backendRefs"`
		} `json:"rules"`
	}
	raw := nestedMap(obj, "spec")
	if raw == nil {
		return nil
	}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &spec); err != nil {
		return nil
	}
	out := []gatewayv1.BackendObjectReference{}
	for _, rule := range spec.Rules {
		out = append(out, rule.BackendRefs...)
	}
	return out
}
