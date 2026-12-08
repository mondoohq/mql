// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

const gatewayAPIGroup = "gateway.networking.k8s.io"

// gatewayRoute holds the parts of a Gateway API route that decide which
// Gateways it attaches to and which backends it sends traffic to.
type gatewayRoute struct {
	kind        string
	namespace   string
	hostnames   []gatewayv1.Hostname
	parentRefs  []gatewayv1.ParentReference
	backendRefs []gatewayv1.BackendObjectReference
	parents     []gatewayv1.RouteParentStatus
}

func gatewayRouteFromHTTPRoute(hr *gatewayv1.HTTPRoute) gatewayRoute {
	r := gatewayRoute{
		kind:       "HTTPRoute",
		namespace:  hr.Namespace,
		hostnames:  hr.Spec.Hostnames,
		parentRefs: hr.Spec.ParentRefs,
		parents:    hr.Status.Parents,
	}
	for _, rule := range hr.Spec.Rules {
		for _, ref := range rule.BackendRefs {
			r.backendRefs = append(r.backendRefs, ref.BackendObjectReference)
		}
	}
	return r
}

func gatewayRouteFromGRPCRoute(gr *gatewayv1.GRPCRoute) gatewayRoute {
	r := gatewayRoute{
		kind:       "GRPCRoute",
		namespace:  gr.Namespace,
		hostnames:  gr.Spec.Hostnames,
		parentRefs: gr.Spec.ParentRefs,
		parents:    gr.Status.Parents,
	}
	for _, rule := range gr.Spec.Rules {
		for _, ref := range rule.BackendRefs {
			r.backendRefs = append(r.backendRefs, ref.BackendObjectReference)
		}
	}
	return r
}

// gatewayAttachmentContext supplies the cluster state that route attachment
// depends on. Namespace labels and ReferenceGrants are only read when a
// listener selects namespaces by label or a backend crosses namespaces.
type gatewayAttachmentContext struct {
	namespaceLabels func(namespace string) (map[string]string, error)
	referenceGrants func() ([]*gatewayv1.ReferenceGrant, error)
	// listenerSet returns the named ListenerSet, or nil when there is none.
	listenerSet func(namespace, name string) (*gatewayv1.ListenerSet, error)
}

// attachesTo reports whether the route is attached to the Gateway.
//
// A parentRef counts when it names the Gateway, or names a ListenerSet that
// is attached to the Gateway (see listenerSetAttachesTo). For each such
// parentRef, the Accepted condition the controller wrote into the route's
// status decides. Without such a condition (a manifest, or a route the
// controller has not reconciled yet) the route is attached when at least one
// listener of the parent (the Gateway's own listeners, or the ListenerSet's)
// selected by the parentRef's sectionName and port admits it: its
// allowedRoutes permit the route's namespace and kind, and the listener and
// route hostnames intersect.
func (r gatewayRoute) attachesTo(gw *gatewayv1.Gateway, ctx gatewayAttachmentContext) (bool, error) {
	for _, ref := range r.parentRefs {
		var listeners []gatewayv1.Listener
		var parentNamespace string
		switch {
		case parentRefNamesGateway(ref, r.namespace, gw.Namespace, gw.Name):
			listeners, parentNamespace = gw.Spec.Listeners, gw.Namespace
		case parentRefIsListenerSet(ref):
			ls, err := lookupListenerSet(ctx, parentRefNamespace(ref, r.namespace), string(ref.Name))
			if err != nil {
				return false, err
			}
			if ls == nil {
				continue
			}
			attached, err := listenerSetAttachesTo(ls, gw, ctx)
			if err != nil {
				return false, err
			}
			if !attached {
				continue
			}
			listeners, parentNamespace = listenerSetListeners(ls), ls.Namespace
		default:
			continue
		}
		if accepted, observed := r.parentAccepted(ref); observed {
			if accepted {
				return true, nil
			}
			continue
		}
		for i := range listeners {
			ok, err := r.listenerAdmits(parentNamespace, &listeners[i], ref, ctx)
			if err != nil {
				return false, err
			}
			if ok {
				return true, nil
			}
		}
	}
	return false, nil
}

// parentRefGroupIsGatewayAPI reports whether a parentRef's group is the
// Gateway API group. An omitted or empty group takes that default.
func parentRefGroupIsGatewayAPI(group *gatewayv1.Group) bool {
	return group == nil || *group == "" || string(*group) == gatewayAPIGroup
}

func parentRefNamespace(ref gatewayv1.ParentReference, routeNamespace string) string {
	if ref.Namespace != nil && *ref.Namespace != "" {
		return string(*ref.Namespace)
	}
	return routeNamespace
}

// parentRefNamesGateway reports whether a parentRef points at the given
// Gateway, applying the defaults for the optional group, kind and namespace.
func parentRefNamesGateway(ref gatewayv1.ParentReference, routeNamespace, gatewayNamespace, gatewayName string) bool {
	if ref.Kind != nil && string(*ref.Kind) != "Gateway" {
		return false
	}
	if !parentRefGroupIsGatewayAPI(ref.Group) {
		return false
	}
	if string(ref.Name) != gatewayName {
		return false
	}
	return parentRefNamespace(ref, routeNamespace) == gatewayNamespace
}

// parentRefIsListenerSet reports whether a parentRef points at a ListenerSet.
func parentRefIsListenerSet(ref gatewayv1.ParentReference) bool {
	return ref.Kind != nil && string(*ref.Kind) == "ListenerSet" && parentRefGroupIsGatewayAPI(ref.Group) && ref.Name != ""
}

func lookupListenerSet(ctx gatewayAttachmentContext, namespace, name string) (*gatewayv1.ListenerSet, error) {
	if ctx.listenerSet == nil {
		return nil, nil
	}
	return ctx.listenerSet(namespace, name)
}

// listenerSetAttachesTo reports whether the ListenerSet is attached to the
// Gateway: its parentRef names the Gateway and the Gateway's
// allowedListeners select the ListenerSet's namespace. An Accepted condition
// in the ListenerSet's status decides when the controller has written one.
func listenerSetAttachesTo(ls *gatewayv1.ListenerSet, gw *gatewayv1.Gateway, ctx gatewayAttachmentContext) (bool, error) {
	namespace, name, ok := listenerSetParentGateway(ls)
	if !ok || namespace != gw.Namespace || name != gw.Name {
		return false, nil
	}
	if cond := metaFindCondition(ls.Status.Conditions, string(gatewayv1.ListenerSetConditionAccepted)); cond != nil {
		switch cond.Status {
		case metav1.ConditionTrue:
			return true, nil
		case metav1.ConditionFalse:
			return false, nil
		}
	}
	// allowedListeners.namespaces.from defaults to None: a Gateway accepts no
	// ListenerSets unless it opts in.
	from := gatewayv1.NamespacesFromNone
	var selector *metav1.LabelSelector
	if al := gw.Spec.AllowedListeners; al != nil && al.Namespaces != nil {
		if al.Namespaces.From != nil {
			from = *al.Namespaces.From
		}
		selector = al.Namespaces.Selector
	}
	return namespaceSelected(from, selector, gw.Namespace, ls.Namespace, ctx)
}

// listenerSetListeners returns the ListenerSet's listeners in the shape of
// Gateway listeners, which carry the same fields.
func listenerSetListeners(ls *gatewayv1.ListenerSet) []gatewayv1.Listener {
	out := make([]gatewayv1.Listener, 0, len(ls.Spec.Listeners))
	for _, l := range ls.Spec.Listeners {
		out = append(out, gatewayv1.Listener(l))
	}
	return out
}

// parentAccepted returns the Accepted condition recorded for this parentRef in
// the route's status. observed is false when no status entry for the parentRef
// carries an Accepted condition. Several controllers may report on the same
// parentRef; one accepting it is enough.
func (r gatewayRoute) parentAccepted(ref gatewayv1.ParentReference) (accepted bool, observed bool) {
	for _, parent := range r.parents {
		if !sameParentRef(parent.ParentRef, ref, r.namespace) {
			continue
		}
		cond := metaFindCondition(parent.Conditions, string(gatewayv1.RouteConditionAccepted))
		if cond == nil {
			continue
		}
		observed = true
		if cond.Status == metav1.ConditionTrue {
			return true, true
		}
	}
	return false, observed
}

func metaFindCondition(conditions []metav1.Condition, conditionType string) *metav1.Condition {
	for i := range conditions {
		if conditions[i].Type == conditionType {
			return &conditions[i]
		}
	}
	return nil
}

// sameParentRef compares two parentRefs after applying the defaults for
// group, kind and namespace.
func sameParentRef(a, b gatewayv1.ParentReference, routeNamespace string) bool {
	norm := func(ref gatewayv1.ParentReference) [6]string {
		group, kind, ns, section, port := gatewayAPIGroup, "Gateway", routeNamespace, "", ""
		if ref.Group != nil && *ref.Group != "" {
			group = string(*ref.Group)
		}
		if ref.Kind != nil {
			kind = string(*ref.Kind)
		}
		if ref.Namespace != nil && *ref.Namespace != "" {
			ns = string(*ref.Namespace)
		}
		if ref.SectionName != nil {
			section = string(*ref.SectionName)
		}
		if ref.Port != nil {
			port = strconv.Itoa(int(*ref.Port))
		}
		return [6]string{group, kind, ns, string(ref.Name), section, port}
	}
	return norm(a) == norm(b)
}

// listenerAdmits reports whether the listener is selected by the parentRef and
// admits the route. parentNamespace is the namespace of the Gateway or
// ListenerSet that defines the listener.
func (r gatewayRoute) listenerAdmits(parentNamespace string, l *gatewayv1.Listener, ref gatewayv1.ParentReference, ctx gatewayAttachmentContext) (bool, error) {
	if ref.SectionName != nil && *ref.SectionName != "" && *ref.SectionName != l.Name {
		return false, nil
	}
	if ref.Port != nil && *ref.Port != l.Port {
		return false, nil
	}
	if !listenerAllowsRouteKind(l, r.kind) {
		return false, nil
	}
	if !listenerHostnameIntersects(l.Hostname, r.hostnames) {
		return false, nil
	}
	return listenerAllowsNamespace(l, parentNamespace, r.namespace, ctx)
}

// listenerAllowsNamespace applies allowedRoutes.namespaces, which defaults to
// routes from the namespace of the listener's Gateway or ListenerSet.
func listenerAllowsNamespace(l *gatewayv1.Listener, parentNamespace, routeNamespace string, ctx gatewayAttachmentContext) (bool, error) {
	from := gatewayv1.NamespacesFromSame
	var selector *metav1.LabelSelector
	if l.AllowedRoutes != nil && l.AllowedRoutes.Namespaces != nil {
		if l.AllowedRoutes.Namespaces.From != nil {
			from = *l.AllowedRoutes.Namespaces.From
		}
		selector = l.AllowedRoutes.Namespaces.Selector
	}
	return namespaceSelected(from, selector, parentNamespace, routeNamespace, ctx)
}

// namespaceSelected applies a from/selector namespace filter, as used by a
// listener's allowedRoutes and a Gateway's allowedListeners, to the namespace
// of the attaching object. ownerNamespace is the namespace "Same" refers to.
func namespaceSelected(from gatewayv1.FromNamespaces, selector *metav1.LabelSelector, ownerNamespace, namespace string, ctx gatewayAttachmentContext) (bool, error) {
	switch from {
	case gatewayv1.NamespacesFromAll:
		return true, nil
	case gatewayv1.NamespacesFromSame:
		return namespace == ownerNamespace, nil
	case gatewayv1.NamespacesFromSelector:
		if selector == nil {
			return false, nil
		}
		sel, err := metav1.LabelSelectorAsSelector(selector)
		if err != nil {
			// An invalid selector selects nothing; the controller rejects it
			// for the same reason.
			return false, nil
		}
		nsLabels := map[string]string{}
		if ctx.namespaceLabels != nil {
			got, err := ctx.namespaceLabels(namespace)
			if err != nil {
				return false, err
			}
			for k, v := range got {
				nsLabels[k] = v
			}
		}
		// The API server sets this label on every namespace; a manifest that
		// omits the namespace object or the label still carries it once applied.
		nsLabels["kubernetes.io/metadata.name"] = namespace
		return sel.Matches(labels.Set(nsLabels)), nil
	default:
		// None, or a value this version does not know.
		return false, nil
	}
}

// listenerAllowsRouteKind applies allowedRoutes.kinds. When the listener lists
// no kinds, the route kinds follow from the listener protocol. A protocol the
// Gateway API does not define is implementation specific, so any route kind
// is assumed to be supported there.
func listenerAllowsRouteKind(l *gatewayv1.Listener, kind string) bool {
	if l.AllowedRoutes != nil && len(l.AllowedRoutes.Kinds) > 0 {
		for _, k := range l.AllowedRoutes.Kinds {
			group := gatewayAPIGroup
			if k.Group != nil {
				group = string(*k.Group)
			}
			if group == gatewayAPIGroup && string(k.Kind) == kind {
				return true
			}
		}
		return false
	}

	switch l.Protocol {
	case gatewayv1.HTTPProtocolType, gatewayv1.HTTPSProtocolType:
		return kind == "HTTPRoute" || kind == "GRPCRoute"
	case gatewayv1.TLSProtocolType:
		if kind == "TLSRoute" {
			return true
		}
		// A listener that terminates TLS can forward the decrypted stream.
		passthrough := l.TLS != nil && l.TLS.Mode != nil && *l.TLS.Mode == gatewayv1.TLSModePassthrough
		return kind == "TCPRoute" && !passthrough
	case gatewayv1.TCPProtocolType:
		return kind == "TCPRoute"
	case gatewayv1.UDPProtocolType:
		return kind == "UDPRoute"
	default:
		return true
	}
}

// listenerHostnameIntersects reports whether a listener hostname and the
// route's hostnames have a hostname in common. Either side being unset matches
// everything; a leading "*." label is a suffix match.
func listenerHostnameIntersects(listener *gatewayv1.Hostname, routeHostnames []gatewayv1.Hostname) bool {
	if listener == nil || *listener == "" || len(routeHostnames) == 0 {
		return true
	}
	for _, h := range routeHostnames {
		if hostnamesIntersect(string(*listener), string(h)) {
			return true
		}
	}
	return false
}

func hostnamesIntersect(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	if a == b {
		return true
	}
	if suffix, ok := strings.CutPrefix(a, "*"); ok && strings.HasSuffix(b, suffix) {
		return true
	}
	if suffix, ok := strings.CutPrefix(b, "*"); ok && strings.HasSuffix(a, suffix) {
		return true
	}
	return false
}

// backendServiceKeys returns the Services the route's backendRefs point at.
// A backendRef into another namespace only counts when a ReferenceGrant in
// that namespace allows this route kind from the route's namespace to refer
// to the Service.
func (r gatewayRoute) backendServiceKeys(keys map[serviceKey]struct{}, ctx gatewayAttachmentContext) error {
	refs, err := permittedServiceBackendRefs(r.kind, r.namespace, r.backendRefs, ctx.referenceGrants)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		addBackendServiceKey(keys, ref, r.namespace)
	}
	return nil
}

// permittedServiceBackendRefs returns the backendRefs of a route of the given
// kind in routeNamespace that point at a core Service the route may refer to:
// one in the route's namespace, or one in another namespace whose
// ReferenceGrants allow the reference. Without such a grant the controller
// refuses the backend (ResolvedRefs=False, RefNotPermitted) and sends it no
// traffic. referenceGrants is only called when a backendRef crosses
// namespaces; nil means there are no grants.
func permittedServiceBackendRefs(routeKind, routeNamespace string, refs []gatewayv1.BackendObjectReference, referenceGrants func() ([]*gatewayv1.ReferenceGrant, error)) ([]gatewayv1.BackendObjectReference, error) {
	var grants []*gatewayv1.ReferenceGrant
	grantsLoaded := false
	out := []gatewayv1.BackendObjectReference{}
	for _, ref := range refs {
		if ref.Kind != nil && string(*ref.Kind) != "Service" {
			continue
		}
		if ref.Group != nil && string(*ref.Group) != "" {
			continue
		}
		ns := routeNamespace
		if ref.Namespace != nil && *ref.Namespace != "" {
			ns = string(*ref.Namespace)
		}
		if ns != routeNamespace {
			if !grantsLoaded {
				grantsLoaded = true
				if referenceGrants != nil {
					var err error
					if grants, err = referenceGrants(); err != nil {
						return nil, err
					}
				}
			}
			if !referenceGrantAllows(grants, routeKind, routeNamespace, ns, string(ref.Name)) {
				continue
			}
		}
		out = append(out, ref)
	}
	return out, nil
}

// referenceGrantAllows reports whether a ReferenceGrant in the target
// namespace lets routes of the given kind in fromNamespace refer to the named
// Service there.
func referenceGrantAllows(grants []*gatewayv1.ReferenceGrant, routeKind, fromNamespace, toNamespace, serviceName string) bool {
	for _, g := range grants {
		if g == nil || g.Namespace != toNamespace {
			continue
		}
		fromOK := false
		for _, f := range g.Spec.From {
			if string(f.Group) == gatewayAPIGroup && string(f.Kind) == routeKind && string(f.Namespace) == fromNamespace {
				fromOK = true
				break
			}
		}
		if !fromOK {
			continue
		}
		for _, t := range g.Spec.To {
			if string(t.Group) != "" || string(t.Kind) != "Service" {
				continue
			}
			if t.Name == nil || *t.Name == "" || string(*t.Name) == serviceName {
				return true
			}
		}
	}
	return false
}
