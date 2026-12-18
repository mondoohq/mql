// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// gatewayRouteFromUnstructured reads a TLSRoute, TCPRoute or UDPRoute. Their
// spec shares hostnames (TLSRoute only), parentRefs and rules[].backendRefs
// with the typed routes, and their status the parents list. A spec or status
// that does not decode contributes nothing.
func gatewayRouteFromUnstructured(kind string, u *unstructured.Unstructured) gatewayRoute {
	r := gatewayRoute{kind: kind}
	if u == nil {
		return r
	}
	r.namespace = u.GetNamespace()
	if raw, ok := u.Object["spec"].(map[string]any); ok {
		var spec struct {
			Hostnames  []gatewayv1.Hostname        `json:"hostnames"`
			ParentRefs []gatewayv1.ParentReference `json:"parentRefs"`
			Rules      []struct {
				BackendRefs []gatewayv1.BackendObjectReference `json:"backendRefs"`
			} `json:"rules"`
		}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &spec); err == nil {
			r.hostnames = spec.Hostnames
			r.parentRefs = spec.ParentRefs
			for _, rule := range spec.Rules {
				r.backendRefs = append(r.backendRefs, rule.BackendRefs...)
			}
		}
	}
	if raw, ok := u.Object["status"].(map[string]any); ok {
		var status struct {
			Parents []gatewayv1.RouteParentStatus `json:"parents"`
		}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &status); err == nil {
			r.parents = status.Parents
		}
	}
	return r
}

// routeOfKind is one scanned route with the parts that decide its attachment
// and backends.
type routeOfKind struct {
	resource any
	route    gatewayRoute
}

// clusterRoutesOfKind returns the scanned routes of one Gateway API kind.
func clusterRoutesOfKind(cluster *mqlK8s, kind string) ([]routeOfKind, error) {
	out := []routeOfKind{}
	switch kind {
	case "HTTPRoute":
		list := cluster.GetHttpRoutes()
		if list.Error != nil {
			return nil, list.Error
		}
		for _, item := range list.Data {
			if r, ok := item.(*mqlK8sHttproute); ok && r.obj != nil {
				out = append(out, routeOfKind{item, gatewayRouteFromHTTPRoute(r.obj)})
			}
		}
	case "GRPCRoute":
		list := cluster.GetGrpcRoutes()
		if list.Error != nil {
			return nil, list.Error
		}
		for _, item := range list.Data {
			if r, ok := item.(*mqlK8sGrpcroute); ok && r.obj != nil {
				out = append(out, routeOfKind{item, gatewayRouteFromGRPCRoute(r.obj)})
			}
		}
	case "TLSRoute":
		list := cluster.GetTlsRoutes()
		if list.Error != nil {
			return nil, list.Error
		}
		for _, item := range list.Data {
			if r, ok := item.(*mqlK8sTlsroute); ok && r.obj != nil {
				out = append(out, routeOfKind{item, gatewayRouteFromUnstructured(kind, r.obj)})
			}
		}
	case "TCPRoute":
		list := cluster.GetTcpRoutes()
		if list.Error != nil {
			return nil, list.Error
		}
		for _, item := range list.Data {
			if r, ok := item.(*mqlK8sTcproute); ok && r.obj != nil {
				out = append(out, routeOfKind{item, gatewayRouteFromUnstructured(kind, r.obj)})
			}
		}
	case "UDPRoute":
		list := cluster.GetUdpRoutes()
		if list.Error != nil {
			return nil, list.Error
		}
		for _, item := range list.Data {
			if r, ok := item.(*mqlK8sUdproute); ok && r.obj != nil {
				out = append(out, routeOfKind{item, gatewayRouteFromUnstructured(kind, r.obj)})
			}
		}
	}
	return out, nil
}

// routesByBackendService indexes the routes of one kind by the namespace/name
// of every Service their backendRefs send traffic to. A backendRef into
// another namespace counts only when a ReferenceGrant there allows it.
func routesByBackendService(cluster *mqlK8s, kind string) (map[string][]any, error) {
	return cachedIndex(cluster, kind+"s by backend service", func() (map[string][]any, error) {
		routes, err := clusterRoutesOfKind(cluster, kind)
		if err != nil {
			return nil, err
		}
		ctx := clusterGatewayAttachmentContext(cluster)
		idx := map[string][]any{}
		for _, r := range routes {
			keys := map[serviceKey]struct{}{}
			if err := r.route.backendServiceKeys(keys, ctx); err != nil {
				return nil, err
			}
			for key := range keys {
				k := key.namespace + "/" + key.name
				idx[k] = append(idx[k], r.resource)
			}
		}
		return idx, nil
	})
}

// routesByGateway indexes the routes of one kind by the namespace/name of
// every Gateway they are attached to (see gatewayRoute.attachesTo).
func routesByGateway(cluster *mqlK8s, kind string) (map[string][]any, error) {
	return cachedIndex(cluster, kind+"s by attached gateway", func() (map[string][]any, error) {
		routes, err := clusterRoutesOfKind(cluster, kind)
		if err != nil {
			return nil, err
		}
		gateways := cluster.GetGateways()
		if gateways.Error != nil {
			return nil, gateways.Error
		}
		byName := map[string]*gatewayv1.Gateway{}
		for _, item := range gateways.Data {
			if gw, ok := item.(*mqlK8sGateway); ok && gw.obj != nil {
				byName[gw.obj.Namespace+"/"+gw.obj.Name] = gw.obj
			}
		}
		ctx := clusterGatewayAttachmentContext(cluster)
		idx := map[string][]any{}
		for _, r := range routes {
			refs := routeRefs{namespace: r.route.namespace, parents: r.route.parentRefs}
			candidates, err := refs.gatewayKeys(func(namespace, name string) (string, bool, error) {
				return clusterListenerSetGateway(cluster, ctx, namespace, name)
			})
			if err != nil {
				return nil, err
			}
			for _, key := range candidates {
				gw, ok := byName[key]
				if !ok {
					continue
				}
				attached, err := r.route.attachesTo(gw, ctx)
				if err != nil {
					return nil, err
				}
				if attached {
					idx[key] = append(idx[key], r.resource)
				}
			}
		}
		return idx, nil
	})
}

// ingressServiceNames returns the names of the Services an Ingress's rules
// and defaultBackend send traffic to. They are all in the Ingress's namespace.
func ingressServiceNames(ing *networkingv1.Ingress) []string {
	out := []string{}
	if ing == nil {
		return out
	}
	if ing.Spec.DefaultBackend != nil && ing.Spec.DefaultBackend.Service != nil && ing.Spec.DefaultBackend.Service.Name != "" {
		out = append(out, ing.Spec.DefaultBackend.Service.Name)
	}
	for _, rule := range ing.Spec.Rules {
		if rule.HTTP == nil {
			continue
		}
		for _, path := range rule.HTTP.Paths {
			if path.Backend.Service != nil && path.Backend.Service.Name != "" {
				out = append(out, path.Backend.Service.Name)
			}
		}
	}
	return out
}

func serviceRoutes(k *mqlK8sService, kind string) ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := routesByBackendService(cluster, kind)
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, k.Namespace.Data+"/"+k.Name.Data), nil
}

func (k *mqlK8sService) ingresses() ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(cluster, "ingresses by backend service", func() (map[string][]any, error) {
		ingresses := cluster.GetIngresses()
		if ingresses.Error != nil {
			return nil, ingresses.Error
		}
		return groupBy(ingresses.Data, func(ing *mqlK8sIngress) []string {
			names := ingressServiceNames(ing.ingress)
			for i := range names {
				names[i] = ing.Namespace.Data + "/" + names[i]
			}
			return names
		}), nil
	})
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, k.Namespace.Data+"/"+k.Name.Data), nil
}

func (k *mqlK8sService) httpRoutes() ([]any, error) { return serviceRoutes(k, "HTTPRoute") }
func (k *mqlK8sService) grpcRoutes() ([]any, error) { return serviceRoutes(k, "GRPCRoute") }
func (k *mqlK8sService) tlsRoutes() ([]any, error)  { return serviceRoutes(k, "TLSRoute") }
func (k *mqlK8sService) tcpRoutes() ([]any, error)  { return serviceRoutes(k, "TCPRoute") }
func (k *mqlK8sService) udpRoutes() ([]any, error)  { return serviceRoutes(k, "UDPRoute") }

// gatewayRoutes returns the routes of one kind attached to the gateway, from
// every namespace (see k8sAllNamespacesRoot).
func gatewayRoutes(k *mqlK8sGateway, kind string) ([]any, error) {
	cluster, err := k8sAllNamespacesRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := routesByGateway(cluster, kind)
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, k.Namespace.Data+"/"+k.Name.Data), nil
}

func (k *mqlK8sGateway) httpRoutes() ([]any, error) { return gatewayRoutes(k, "HTTPRoute") }
func (k *mqlK8sGateway) grpcRoutes() ([]any, error) { return gatewayRoutes(k, "GRPCRoute") }
func (k *mqlK8sGateway) tlsRoutes() ([]any, error)  { return gatewayRoutes(k, "TLSRoute") }
func (k *mqlK8sGateway) tcpRoutes() ([]any, error)  { return gatewayRoutes(k, "TCPRoute") }
func (k *mqlK8sGateway) udpRoutes() ([]any, error)  { return gatewayRoutes(k, "UDPRoute") }

func (k *mqlK8sGatewayclass) gateways() ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(cluster, "gateways by class name", func() (map[string][]any, error) {
		gateways := cluster.GetGateways()
		if gateways.Error != nil {
			return nil, gateways.Error
		}
		return groupBy(gateways.Data, func(gw *mqlK8sGateway) []string {
			if gw.GatewayClassName.Data == "" {
				return nil
			}
			return []string{gw.GatewayClassName.Data}
		}), nil
	})
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, k.Name.Data), nil
}

func (k *mqlK8sIngressclass) ingresses() ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(cluster, "ingresses by class name", func() (map[string][]any, error) {
		ingresses := cluster.GetIngresses()
		if ingresses.Error != nil {
			return nil, ingresses.Error
		}
		return groupBy(ingresses.Data, func(ing *mqlK8sIngress) []string {
			if ing.ingress == nil || ing.ingress.Spec.IngressClassName == nil || *ing.ingress.Spec.IngressClassName == "" {
				return nil
			}
			return []string{*ing.ingress.Spec.IngressClassName}
		}), nil
	})
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, k.Name.Data), nil
}
