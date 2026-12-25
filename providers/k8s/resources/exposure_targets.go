// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sort"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// serviceKey identifies a Service by namespace and name, used to deduplicate
// backend references when resolving ingress and gateway routing targets.
type serviceKey struct {
	namespace string
	name      string
}

func k8sCluster(runtime *plugin.Runtime) (*mqlK8s, error) {
	o, err := CreateResource(runtime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return o.(*mqlK8s), nil
}

// pods returns the pods selected by the service's label selector. Selectorless
// services select no pods, and neither do ExternalName services: Kubernetes
// ignores their selector and creates no endpoints for them.
func (k *mqlK8sService) pods() ([]any, error) {
	svc, err := k.getService()
	if err != nil {
		return nil, err
	}
	if !serviceSelectsPods(svc) {
		return []any{}, nil
	}
	return podsMatchingSelector(k.MqlRuntime, &metav1.LabelSelector{MatchLabels: svc.Spec.Selector}, svc.Namespace)
}

// serviceSelectsPods reports whether the service's selector picks its
// endpoints. The selector is ignored for ExternalName services.
func serviceSelectsPods(svc *corev1.Service) bool {
	return len(svc.Spec.Selector) > 0 && svc.Spec.Type != corev1.ServiceTypeExternalName
}

// services returns the services in the pod's namespace whose label selector
// matches the pod, the reverse of k8s.service.pods.
func (k *mqlK8sPod) services() ([]any, error) {
	pod, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return servicesSelecting(k.MqlRuntime, pod.Namespace, pod.Labels)
}

// exposures returns the network exposures that route to this pod, the inverse of
// k8s.networkExposure.pods. It lets a query pivot from a risky workload to the
// internet exposure that reaches it.
func (k *mqlK8sPod) exposures() ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	exps, byPod, err := cluster.exposurePositionsByPod()
	if err != nil {
		return nil, err
	}
	positions := byPod[k.MqlID()]
	out := make([]any, 0, len(positions))
	for _, i := range positions {
		out = append(out, exps[i])
	}
	return out, nil
}

// exposurePositionsByPod returns the cluster's network exposures and, for
// each pod id, the positions in that list of the exposures that route to the
// pod, in ascending order. It is built once per cluster: pod.exposures and
// the workload exposures accessors run for every pod and workload, and
// resolving every exposure's pods for each of them would cost
// O(pods x exposures) resolutions over a scan.
func (k *mqlK8s) exposurePositionsByPod() ([]any, map[string][]int, error) {
	exps := k.GetNetworkExposures()
	if exps.Error != nil {
		return nil, nil, exps.Error
	}

	k.lock.Lock()
	cached := k.podExposures
	k.lock.Unlock()
	if cached != nil {
		return exps.Data, cached, nil
	}

	index := map[string][]int{}
	for i := range exps.Data {
		exp, ok := exps.Data[i].(*mqlK8sNetworkExposure)
		if !ok {
			continue
		}
		pods := exp.GetPods()
		if pods.Error != nil {
			return nil, nil, pods.Error
		}
		for _, p := range pods.Data {
			mp, ok := p.(*mqlK8sPod)
			if !ok {
				continue
			}
			id := mp.MqlID()
			// an exposure lists each pod once, but stay safe if it doesn't
			if n := len(index[id]); n > 0 && index[id][n-1] == i {
				continue
			}
			index[id] = append(index[id], i)
		}
	}

	// another caller may have built the index while this one did; keep the
	// first so every caller shares one map
	k.lock.Lock()
	if k.podExposures == nil {
		k.podExposures = index
	}
	index = k.podExposures
	k.lock.Unlock()
	return exps.Data, index, nil
}

// exposuresForPods returns the network exposures that route to any of the
// given pods, in the cluster's stable exposure order, deduplicated by
// exposure. It is the shared fold behind the workload-level exposures
// accessors: a workload is exposed exactly when one of its pods is.
func exposuresForPods(runtime *plugin.Runtime, pods []any) ([]any, error) {
	if len(pods) == 0 {
		return []any{}, nil
	}
	want := make(map[string]struct{}, len(pods))
	for _, p := range pods {
		if mp, ok := p.(*mqlK8sPod); ok {
			want[mp.MqlID()] = struct{}{}
		}
	}

	cluster, err := k8sCluster(runtime)
	if err != nil {
		return nil, err
	}
	exps, byPod, err := cluster.exposurePositionsByPod()
	if err != nil {
		return nil, err
	}

	hit := make([]bool, len(exps))
	for id := range want {
		for _, i := range byPod[id] {
			hit[i] = true
		}
	}
	out := []any{}
	for i := range exps {
		if hit[i] {
			out = append(out, exps[i])
		}
	}
	return out, nil
}

// exposuresForWorkload returns the network exposures that route to a
// workload, in the cluster's stable exposure order and without duplicates:
// the exposures that reach one of its pods, and the exposures whose backing
// Service is one of the workload's services, the Services selecting its pod
// template labels. The second set keeps the answer from depending on pods
// existing, which they don't in manifest scans, admission reviews, or for a
// workload scaled to zero.
func exposuresForWorkload(runtime *plugin.Runtime, pods *plugin.TValue[[]any], services *plugin.TValue[[]any]) ([]any, error) {
	if pods.Error != nil {
		return nil, pods.Error
	}
	if services.Error != nil {
		return nil, services.Error
	}
	byPods, err := exposuresForPods(runtime, pods.Data)
	if err != nil {
		return nil, err
	}
	if len(services.Data) == 0 {
		return byPods, nil
	}

	cluster, err := k8sCluster(runtime)
	if err != nil {
		return nil, err
	}
	exps := cluster.GetNetworkExposures()
	if exps.Error != nil {
		return nil, exps.Error
	}
	byService, err := cluster.exposurePositionsByBackingService()
	if err != nil {
		return nil, err
	}

	hit := make([]bool, len(exps.Data))
	for _, item := range services.Data {
		s, ok := item.(*mqlK8sService)
		if !ok {
			continue
		}
		svc, err := s.getService()
		if err != nil {
			return nil, err
		}
		for _, i := range byService[serviceKey{svc.Namespace, svc.Name}] {
			// The exposure of a Service of the same name in another manifest
			// file is not this Service's.
			exp := exps.Data[i].(*mqlK8sNetworkExposure)
			if exp.SourceKind.Data == "Service" && idSuffix(exp.MqlID()) != idSuffix(s.MqlID()) {
				continue
			}
			hit[i] = true
		}
	}
	podHits := make(map[string]struct{}, len(byPods))
	for _, e := range byPods {
		if exp, ok := e.(*mqlK8sNetworkExposure); ok {
			podHits[exp.MqlID()] = struct{}{}
		}
	}

	out := []any{}
	for i := range exps.Data {
		exp, ok := exps.Data[i].(*mqlK8sNetworkExposure)
		if !ok {
			continue
		}
		if _, viaPod := podHits[exp.MqlID()]; viaPod || hit[i] {
			out = append(out, exp)
		}
	}
	return out, nil
}

// exposurePositionsByBackingService maps each Service to the positions, in
// the cluster's network exposure list, of the exposures that route through
// it. It is built once per cluster, since every workload's exposures read it.
func (k *mqlK8s) exposurePositionsByBackingService() (map[serviceKey][]int, error) {
	return cachedIndex(k, "network exposure positions by backing service", func() (map[serviceKey][]int, error) {
		exps := k.GetNetworkExposures()
		if exps.Error != nil {
			return nil, exps.Error
		}
		out := map[serviceKey][]int{}
		for i := range exps.Data {
			exp, ok := exps.Data[i].(*mqlK8sNetworkExposure)
			if !ok {
				continue
			}
			keys, err := exposureBackingServiceKeys(k, exp)
			if err != nil {
				return nil, err
			}
			for key := range keys {
				out[key] = append(out[key], i)
			}
		}
		return out, nil
	})
}

// exposureBackingServiceKeys returns the Services an exposure routes through,
// following the same paths as k8s.networkExposure.pods: a Service exposure is
// its own backing Service, an Ingress routes to the Services of its rules and
// default backend, a Gateway to the backends of the routes attached to it, and
// a Gateway API route to its backend references. Pod-sourced (hostNetwork,
// hostPort) and HBN exposures route through no Service.
func exposureBackingServiceKeys(cluster *mqlK8s, exp *mqlK8sNetworkExposure) (map[serviceKey]struct{}, error) {
	keys := map[serviceKey]struct{}{}
	ns, name := exp.Namespace.Data, exp.Name.Data
	switch exp.SourceKind.Data {
	case "Service":
		keys[serviceKey{ns, name}] = struct{}{}
	case "Ingress":
		ing := exp.GetIngress()
		if ing.Error != nil {
			return nil, ing.Error
		}
		if ing.Data == nil {
			break
		}
		obj, err := ing.Data.getIngress()
		if err != nil {
			return nil, err
		}
		for _, svcName := range ingressServiceNames(obj) {
			keys[serviceKey{obj.Namespace, svcName}] = struct{}{}
		}
	case "Gateway":
		gw := exp.GetGateway()
		if gw.Error != nil {
			return nil, gw.Error
		}
		if gw.Data == nil || gw.Data.obj == nil {
			break
		}
		if err := gatewayBackendServiceKeys(cluster, gw.Data.obj, keys); err != nil {
			return nil, err
		}
	case "HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute", "UDPRoute":
		if err := gatewayRouteBackendServiceKeys(cluster, exp.SourceKind.Data, ns, name, exp.MqlID(), keys); err != nil {
			return nil, err
		}
	}
	return keys, nil
}

// exposures returns the network exposures that route to this deployment's
// pods or, through a Service, to its pod template. This is what lets a
// controller-managed workload be attributed the internet exposure its pods
// serve: the pods themselves are represented by their controller, so the
// exposure has to surface here.
func (k *mqlK8sDeployment) exposures() ([]any, error) {
	return exposuresForWorkload(k.MqlRuntime, k.GetPods(), k.GetServices())
}

// exposures returns the network exposures that route to this DaemonSet's pods
// or, through a Service, to its pod template.
func (k *mqlK8sDaemonset) exposures() ([]any, error) {
	return exposuresForWorkload(k.MqlRuntime, k.GetPods(), k.GetServices())
}

// exposures returns the network exposures that route to this StatefulSet's pods
// or, through a Service, to its pod template.
func (k *mqlK8sStatefulset) exposures() ([]any, error) {
	return exposuresForWorkload(k.MqlRuntime, k.GetPods(), k.GetServices())
}

// exposures returns the network exposures that route to this ReplicaSet's pods
// or, through a Service, to its pod template.
func (k *mqlK8sReplicaset) exposures() ([]any, error) {
	return exposuresForWorkload(k.MqlRuntime, k.GetPods(), k.GetServices())
}

// pods returns the pods behind the ingress, resolved through the services its
// rules and default backend route to.
func (k *mqlK8sIngress) pods() ([]any, error) {
	ing, err := k.getIngress()
	if err != nil {
		return nil, err
	}
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}

	keys := map[serviceKey]struct{}{}
	for _, name := range ingressServiceNames(ing) {
		keys[serviceKey{ing.Namespace, name}] = struct{}{}
	}
	return podsForServiceKeys(cluster, keys)
}

// pods returns the pods behind the gateway, resolved through the HTTPRoutes and
// GRPCRoutes attached to it and the services their backend references route to.
// A route counts only when it is attached to the gateway, directly or through
// a ListenerSet the gateway accepts (see gatewayRoute.attachesTo), and a
// backend in another namespace only when a ReferenceGrant permits it. Layer-4
// routes (TCPRoute, TLSRoute, UDPRoute) are not folded in. Routes and
// backends are read from every namespace, also on an asset scoped to the
// gateway's namespace (see k8sAllNamespacesRoot).
func (k *mqlK8sGateway) pods() ([]any, error) {
	cluster, err := k8sAllNamespacesRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	keys := map[serviceKey]struct{}{}
	if err := gatewayBackendServiceKeys(cluster, k.obj, keys); err != nil {
		return nil, err
	}
	return podsForServiceKeys(cluster, keys)
}

// gatewayBackendServiceKeys adds to keys the Services that the HTTPRoutes and
// GRPCRoutes attached to the gateway route to, under the attachment and
// ReferenceGrant rules described on k8s.gateway.pods.
func gatewayBackendServiceKeys(cluster *mqlK8s, gw *gatewayv1.Gateway, keys map[serviceKey]struct{}) error {
	routes := []gatewayRoute{}
	httpRoutes := cluster.GetHttpRoutes()
	if httpRoutes.Error != nil {
		return httpRoutes.Error
	}
	for i := range httpRoutes.Data {
		if hr, ok := httpRoutes.Data[i].(*mqlK8sHttproute); ok && hr.obj != nil {
			routes = append(routes, gatewayRouteFromHTTPRoute(hr.obj))
		}
	}
	grpcRoutes := cluster.GetGrpcRoutes()
	if grpcRoutes.Error != nil {
		return grpcRoutes.Error
	}
	for i := range grpcRoutes.Data {
		if gr, ok := grpcRoutes.Data[i].(*mqlK8sGrpcroute); ok && gr.obj != nil {
			routes = append(routes, gatewayRouteFromGRPCRoute(gr.obj))
		}
	}

	ctx := clusterGatewayAttachmentContext(cluster)
	for _, route := range routes {
		attached, err := route.attachesTo(gw, ctx)
		if err != nil {
			return err
		}
		if !attached {
			continue
		}
		if err := route.backendServiceKeys(keys, ctx); err != nil {
			return err
		}
	}
	return nil
}

// clusterGatewayAttachmentContext reads namespace labels, ReferenceGrants and
// ListenerSets from the cluster's cached lists, fetching each list on first
// use.
func clusterGatewayAttachmentContext(cluster *mqlK8s) gatewayAttachmentContext {
	return gatewayAttachmentContext{
		namespaceLabels: func(namespace string) (map[string]string, error) {
			namespaces := cluster.GetNamespaces()
			if namespaces.Error != nil {
				return nil, namespaces.Error
			}
			return namespaceLabelsByName(namespaces.Data)[namespace], nil
		},
		referenceGrants: func() ([]*gatewayv1.ReferenceGrant, error) {
			grants := cluster.GetReferenceGrants()
			if grants.Error != nil {
				return nil, grants.Error
			}
			out := make([]*gatewayv1.ReferenceGrant, 0, len(grants.Data))
			for i := range grants.Data {
				if g, ok := grants.Data[i].(*mqlK8sReferencegrant); ok && g.obj != nil {
					out = append(out, g.obj)
				}
			}
			return out, nil
		},
		listenerSet: func(namespace, name string) (*gatewayv1.ListenerSet, error) {
			idx, err := namespacedNameIndex(cluster, listenerSetsIndex, listListenerSets)
			if err != nil {
				return nil, err
			}
			for _, x := range idx[namespace+"/"+name] {
				if ls, ok := x.(*mqlK8sListenerSet); ok && ls.obj != nil {
					return ls.obj, nil
				}
			}
			return nil, nil
		},
	}
}

// pods returns the pods behind a normalized network exposure by resolving its
// source object (Service, Ingress, Gateway, or Gateway API route) to the
// workloads behind it.
func (k *mqlK8sNetworkExposure) pods() ([]any, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ns := k.Namespace.Data
	name := k.Name.Data

	switch k.SourceKind.Data {
	case "Service":
		svcs := cluster.GetServices()
		if svcs.Error != nil {
			return nil, svcs.Error
		}
		named := itemsNamed(svcs.Data, func(r *mqlK8sService) bool { return r.Namespace.Data == ns && r.Name.Data == name })
		if s, ok := derivedFrom(k.MqlID(), named); ok {
			pods := s.GetPods()
			return pods.Data, pods.Error
		}
	case "Ingress":
		ingresses := cluster.GetIngresses()
		if ingresses.Error != nil {
			return nil, ingresses.Error
		}
		named := itemsNamed(ingresses.Data, func(r *mqlK8sIngress) bool { return r.Namespace.Data == ns && r.Name.Data == name })
		if ing, ok := derivedFrom(k.MqlID(), named); ok {
			pods := ing.GetPods()
			return pods.Data, pods.Error
		}
	case "Gateway":
		gateways := cluster.GetGateways()
		if gateways.Error != nil {
			return nil, gateways.Error
		}
		named := itemsNamed(gateways.Data, func(r *mqlK8sGateway) bool { return r.Namespace.Data == ns && r.Name.Data == name })
		if gw, ok := derivedFrom(k.MqlID(), named); ok {
			pods := gw.GetPods()
			return pods.Data, pods.Error
		}
	case "Pod":
		// Host-network and hostPort exposures are sourced from the pod itself.
		k8sPods := cluster.GetPods()
		if k8sPods.Error != nil {
			return nil, k8sPods.Error
		}
		named := itemsNamed(k8sPods.Data, func(r *mqlK8sPod) bool { return r.Namespace.Data == ns && r.Name.Data == name })
		if p, ok := derivedFrom(k.MqlID(), named); ok {
			return []any{p}, nil
		}
	case "HTTPRoute", "GRPCRoute", "TLSRoute", "TCPRoute", "UDPRoute":
		// A route may send traffic to a Service in another namespace that a
		// ReferenceGrant allows, which a namespace-scoped asset does not list.
		all, err := k8sAllNamespacesRoot(k.MqlRuntime)
		if err != nil {
			return nil, err
		}
		return gatewayRouteExposurePods(all, k.SourceKind.Data, ns, name, k.MqlID())
	}

	// HBN and other non-Kubernetes sources have no in-cluster workload to
	// resolve, and a source object can have been deleted while the exposure
	// record lingers.
	return []any{}, nil
}

// exposureSource returns the resource of the given cluster list whose
// namespace and name match the exposure's source, when the exposure's
// sourceKind is kind. Any other kind, or a source object that is no longer
// listed, leaves the field null.
func exposureSource[T plugin.Resource](
	k *mqlK8sNetworkExposure,
	kind string,
	field *plugin.TValue[T],
	list func(*mqlK8s) *plugin.TValue[[]any],
	key func(T) (namespace string, name string),
) (T, error) {
	var none T
	if k.SourceKind.Data == kind {
		cluster, err := k8sCluster(k.MqlRuntime)
		if err != nil {
			return none, err
		}
		items := list(cluster)
		if items.Error != nil {
			return none, items.Error
		}
		named := itemsNamed(items.Data, func(r T) bool {
			ns, name := key(r)
			return ns == k.Namespace.Data && name == k.Name.Data
		})
		if r, ok := derivedFrom(k.MqlID(), named); ok {
			return r, nil
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return none, nil
}

func (k *mqlK8sNetworkExposure) service() (*mqlK8sService, error) {
	return exposureSource(k, "Service", &k.Service, (*mqlK8s).GetServices,
		func(r *mqlK8sService) (string, string) { return r.Namespace.Data, r.Name.Data })
}

func (k *mqlK8sNetworkExposure) ingress() (*mqlK8sIngress, error) {
	return exposureSource(k, "Ingress", &k.Ingress, (*mqlK8s).GetIngresses,
		func(r *mqlK8sIngress) (string, string) { return r.Namespace.Data, r.Name.Data })
}

func (k *mqlK8sNetworkExposure) gateway() (*mqlK8sGateway, error) {
	return exposureSource(k, "Gateway", &k.Gateway, (*mqlK8s).GetGateways,
		func(r *mqlK8sGateway) (string, string) { return r.Namespace.Data, r.Name.Data })
}

func (k *mqlK8sNetworkExposure) pod() (*mqlK8sPod, error) {
	return exposureSource(k, "Pod", &k.Pod, (*mqlK8s).GetPods,
		func(r *mqlK8sPod) (string, string) { return r.Namespace.Data, r.Name.Data })
}

func (k *mqlK8sNetworkExposure) httpRoute() (*mqlK8sHttproute, error) {
	return exposureSource(k, "HTTPRoute", &k.HttpRoute, (*mqlK8s).GetHttpRoutes,
		func(r *mqlK8sHttproute) (string, string) { return r.Namespace.Data, r.Name.Data })
}

func (k *mqlK8sNetworkExposure) grpcRoute() (*mqlK8sGrpcroute, error) {
	return exposureSource(k, "GRPCRoute", &k.GrpcRoute, (*mqlK8s).GetGrpcRoutes,
		func(r *mqlK8sGrpcroute) (string, string) { return r.Namespace.Data, r.Name.Data })
}

func (k *mqlK8sNetworkExposure) tlsRoute() (*mqlK8sTlsroute, error) {
	return exposureSource(k, "TLSRoute", &k.TlsRoute, (*mqlK8s).GetTlsRoutes,
		func(r *mqlK8sTlsroute) (string, string) { return r.Namespace.Data, r.Name.Data })
}

func (k *mqlK8sNetworkExposure) tcpRoute() (*mqlK8sTcproute, error) {
	return exposureSource(k, "TCPRoute", &k.TcpRoute, (*mqlK8s).GetTcpRoutes,
		func(r *mqlK8sTcproute) (string, string) { return r.Namespace.Data, r.Name.Data })
}

func (k *mqlK8sNetworkExposure) udpRoute() (*mqlK8sUdproute, error) {
	return exposureSource(k, "UDPRoute", &k.UdpRoute, (*mqlK8s).GetUdpRoutes,
		func(r *mqlK8sUdproute) (string, string) { return r.Namespace.Data, r.Name.Data })
}

// External DNS controller annotations naming the public DNS names of an
// object. Releases before external-dns v0.22.0 read the alpha prefix.
const (
	externalDNSHostnameAnnotation       = "external-dns.kubernetes.io/hostname"
	legacyExternalDNSHostnameAnnotation = "external-dns.alpha.kubernetes.io/hostname"
)

// annotatedSource is a source object of a network exposure that carries
// annotations.
type annotatedSource interface {
	comparable
	GetAnnotations() *plugin.TValue[map[string]any]
}

// sourceAnnotations returns the annotations of an exposure's resolved source
// object, or nil when the source did not resolve.
func sourceAnnotations[T annotatedSource](src *plugin.TValue[T]) (map[string]any, error) {
	if src.Error != nil {
		return nil, src.Error
	}
	var none T
	if src.Data == none {
		return nil, nil
	}
	annotations := src.Data.GetAnnotations()
	if annotations.Error != nil {
		return nil, annotations.Error
	}
	return annotations.Data, nil
}

// dnsNames returns the public DNS names that the external-dns hostname
// annotation of the exposure's source object asks a DNS controller to publish.
// external-dns reads the annotation from Services, Ingresses, pods, and Gateway
// API routes, but not from Gateways, so Gateway and HBN exposures have none.
func (k *mqlK8sNetworkExposure) dnsNames() ([]any, error) {
	var annotations map[string]any
	var err error
	switch k.SourceKind.Data {
	case "Service":
		annotations, err = sourceAnnotations(k.GetService())
	case "Ingress":
		annotations, err = sourceAnnotations(k.GetIngress())
	case "Pod":
		annotations, err = sourceAnnotations(k.GetPod())
	case "HTTPRoute":
		annotations, err = sourceAnnotations(k.GetHttpRoute())
	case "GRPCRoute":
		annotations, err = sourceAnnotations(k.GetGrpcRoute())
	case "TLSRoute":
		annotations, err = sourceAnnotations(k.GetTlsRoute())
	case "TCPRoute":
		annotations, err = sourceAnnotations(k.GetTcpRoute())
	case "UDPRoute":
		annotations, err = sourceAnnotations(k.GetUdpRoute())
	}
	if err != nil {
		return nil, err
	}
	names := externalDNSHostnames(annotations)
	out := make([]any, len(names))
	for i, name := range names {
		out[i] = name
	}
	return out, nil
}

// externalDNSHostnames parses the external-dns hostname annotation into sorted,
// lowercased, unique names. Like external-dns, it drops spaces and empty
// entries of the comma-separated list, and reads the current annotation over
// the legacy alpha one when both are set. A trailing dot is dropped, since
// "example.com." and "example.com" are the same name.
func externalDNSHostnames(annotations map[string]any) []string {
	value, ok := annotations[externalDNSHostnameAnnotation].(string)
	if !ok {
		value, _ = annotations[legacyExternalDNSHostnameAnnotation].(string)
	}
	seen := map[string]struct{}{}
	names := []string{}
	for _, name := range strings.Split(value, ",") {
		name = strings.TrimSuffix(strings.ToLower(strings.Join(strings.Fields(name), "")), ".")
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// addBackendServiceKey records a backend reference as a Service key when it
// points at a core-group Service, defaulting the namespace to the route's.
func addBackendServiceKey(keys map[serviceKey]struct{}, ref gatewayv1.BackendObjectReference, routeNamespace string) {
	if ref.Kind != nil && string(*ref.Kind) != "Service" {
		return
	}
	if ref.Group != nil && string(*ref.Group) != "" {
		return
	}
	if ref.Name == "" {
		return
	}
	ns := routeNamespace
	if ref.Namespace != nil && *ref.Namespace != "" {
		ns = string(*ref.Namespace)
	}
	keys[serviceKey{ns, string(ref.Name)}] = struct{}{}
}

// podsForServiceKeys unions the pods of every service of the root whose key is
// in the set, deduplicating by pod id. It iterates the cluster's services in their stable
// order so the result is deterministic.
func podsForServiceKeys(cluster *mqlK8s, keys map[serviceKey]struct{}) ([]any, error) {
	if len(keys) == 0 {
		return []any{}, nil
	}
	svcs := cluster.GetServices()
	if svcs.Error != nil {
		return nil, svcs.Error
	}

	seen := map[string]struct{}{}
	out := []any{}
	for i := range svcs.Data {
		s, ok := svcs.Data[i].(*mqlK8sService)
		if !ok {
			continue
		}
		svc, err := s.getService()
		if err != nil {
			return nil, err
		}
		if _, want := keys[serviceKey{svc.Namespace, svc.Name}]; !want {
			continue
		}
		if !serviceSelectsPods(svc) {
			continue
		}
		// The pods come from the same root as the services, which may list
		// more namespaces than the root service.pods reads.
		pods, err := rootPodsMatchingSelector(cluster, &metav1.LabelSelector{MatchLabels: svc.Spec.Selector}, svc.Namespace)
		if err != nil {
			return nil, err
		}
		for _, p := range pods {
			pod, ok := p.(*mqlK8sPod)
			if !ok {
				continue
			}
			id := pod.MqlID()
			if _, dup := seen[id]; dup {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, p)
		}
	}
	return out, nil
}
