// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

// All cases are synthetic: they encode the Gateway API v1.7.0 attachment
// rules (ParentReference, Listener, AllowedRoutes, ReferenceGrant docs); no
// live Gateway API controller was available.

func testGateway(listeners ...gatewayv1.Listener) *gatewayv1.Gateway {
	gw := &gatewayv1.Gateway{}
	gw.Name = "edge"
	gw.Namespace = "infra"
	gw.Spec.Listeners = listeners
	return gw
}

func httpListener(name string, port int32) gatewayv1.Listener {
	return gatewayv1.Listener{Name: gatewayv1.SectionName(name), Protocol: gatewayv1.HTTPProtocolType, Port: gatewayv1.PortNumber(port)}
}

func fromNamespaces(l gatewayv1.Listener, from gatewayv1.FromNamespaces, selector *metav1.LabelSelector) gatewayv1.Listener {
	l.AllowedRoutes = &gatewayv1.AllowedRoutes{Namespaces: &gatewayv1.RouteNamespaces{From: &from, Selector: selector}}
	return l
}

func edgeRef() gatewayv1.ParentReference {
	ns := gatewayv1.Namespace("infra")
	return gatewayv1.ParentReference{Name: "edge", Namespace: &ns}
}

func acceptedStatus(ref gatewayv1.ParentReference, status metav1.ConditionStatus) gatewayv1.RouteParentStatus {
	return gatewayv1.RouteParentStatus{
		ParentRef:  ref,
		Conditions: []metav1.Condition{{Type: "Accepted", Status: status}},
	}
}

func TestGatewayRouteAttachesTo(t *testing.T) {
	nsLabels := map[string]map[string]string{
		"team-a": {"gateway-access": "true"},
		"team-b": {},
	}
	ctx := gatewayAttachmentContext{
		namespaceLabels: func(ns string) (map[string]string, error) { return nsLabels[ns], nil },
	}
	accessSelector := &metav1.LabelSelector{MatchLabels: map[string]string{"gateway-access": "true"}}
	section := func(s string) *gatewayv1.SectionName { v := gatewayv1.SectionName(s); return &v }
	port := func(p int32) *gatewayv1.PortNumber { v := gatewayv1.PortNumber(p); return &v }

	tests := []struct {
		name  string
		gw    *gatewayv1.Gateway
		route gatewayRoute
		want  bool
	}{
		{
			name:  "default allowedRoutes admits the gateway's namespace",
			gw:    testGateway(httpListener("http", 80)),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "infra", parentRefs: []gatewayv1.ParentReference{{Name: "edge"}}},
			want:  true,
		},
		{
			name:  "default allowedRoutes rejects another namespace",
			gw:    testGateway(httpListener("http", 80)),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "team-a", parentRefs: []gatewayv1.ParentReference{edgeRef()}},
			want:  false,
		},
		{
			name:  "From All admits another namespace",
			gw:    testGateway(fromNamespaces(httpListener("http", 80), gatewayv1.NamespacesFromAll, nil)),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "team-b", parentRefs: []gatewayv1.ParentReference{edgeRef()}},
			want:  true,
		},
		{
			name:  "From None admits nothing",
			gw:    testGateway(fromNamespaces(httpListener("http", 80), gatewayv1.NamespacesFromNone, nil)),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "infra", parentRefs: []gatewayv1.ParentReference{{Name: "edge"}}},
			want:  false,
		},
		{
			name:  "From Selector admits a labelled namespace",
			gw:    testGateway(fromNamespaces(httpListener("http", 80), gatewayv1.NamespacesFromSelector, accessSelector)),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "team-a", parentRefs: []gatewayv1.ParentReference{edgeRef()}},
			want:  true,
		},
		{
			name:  "From Selector rejects an unlabelled namespace",
			gw:    testGateway(fromNamespaces(httpListener("http", 80), gatewayv1.NamespacesFromSelector, accessSelector)),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "team-b", parentRefs: []gatewayv1.ParentReference{edgeRef()}},
			want:  false,
		},
		{
			name: "From Selector matches the namespace name label the API server sets",
			gw: testGateway(fromNamespaces(httpListener("http", 80), gatewayv1.NamespacesFromSelector,
				&metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "team-b"}})),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "team-b", parentRefs: []gatewayv1.ParentReference{edgeRef()}},
			want:  true,
		},
		{
			name: "explicit kinds exclude HTTPRoute",
			gw: func() *gatewayv1.Gateway {
				l := httpListener("http", 80)
				l.AllowedRoutes = &gatewayv1.AllowedRoutes{Kinds: []gatewayv1.RouteGroupKind{{Kind: "GRPCRoute"}}}
				return testGateway(l)
			}(),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "infra", parentRefs: []gatewayv1.ParentReference{{Name: "edge"}}},
			want:  false,
		},
		{
			name:  "HTTP listener does not take a TCPRoute",
			gw:    testGateway(httpListener("http", 80)),
			route: gatewayRoute{kind: "TCPRoute", namespace: "infra", parentRefs: []gatewayv1.ParentReference{{Name: "edge"}}},
			want:  false,
		},
		{
			name:  "sectionName naming no listener",
			gw:    testGateway(httpListener("http", 80)),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "infra", parentRefs: []gatewayv1.ParentReference{{Name: "edge", SectionName: section("https")}}},
			want:  false,
		},
		{
			name:  "sectionName selects the one listener that admits the route",
			gw:    testGateway(httpListener("internal", 8080), fromNamespaces(httpListener("public", 80), gatewayv1.NamespacesFromAll, nil)),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "team-b", parentRefs: []gatewayv1.ParentReference{{Name: "edge", Namespace: edgeRef().Namespace, SectionName: section("public")}}},
			want:  true,
		},
		{
			name:  "port selecting no listener",
			gw:    testGateway(httpListener("http", 80)),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "infra", parentRefs: []gatewayv1.ParentReference{{Name: "edge", Port: port(443)}}},
			want:  false,
		},
		{
			name: "listener and route hostnames do not intersect",
			gw: func() *gatewayv1.Gateway {
				l := httpListener("http", 80)
				l.Hostname = refTo(gatewayv1.Hostname("*.example.com"))
				return testGateway(l)
			}(),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "infra", hostnames: []gatewayv1.Hostname{"app.example.org"}, parentRefs: []gatewayv1.ParentReference{{Name: "edge"}}},
			want:  false,
		},
		{
			name:  "parentRef to another gateway",
			gw:    testGateway(httpListener("http", 80)),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "infra", parentRefs: []gatewayv1.ParentReference{{Name: "other"}}},
			want:  false,
		},
		{
			name: "controller rejected the route though the spec admits it",
			gw:   testGateway(httpListener("http", 80)),
			route: gatewayRoute{
				kind: "HTTPRoute", namespace: "infra",
				parentRefs: []gatewayv1.ParentReference{{Name: "edge"}},
				parents:    []gatewayv1.RouteParentStatus{acceptedStatus(gatewayv1.ParentReference{Name: "edge"}, metav1.ConditionFalse)},
			},
			want: false,
		},
		{
			name: "controller accepted the route though the spec rules reject it",
			gw:   testGateway(httpListener("http", 80)),
			route: gatewayRoute{
				kind: "HTTPRoute", namespace: "team-a",
				parentRefs: []gatewayv1.ParentReference{edgeRef()},
				parents:    []gatewayv1.RouteParentStatus{acceptedStatus(edgeRef(), metav1.ConditionTrue)},
			},
			want: true,
		},
		{
			name: "status for a different sectionName falls back to the spec",
			gw:   testGateway(httpListener("http", 80)),
			route: gatewayRoute{
				kind: "HTTPRoute", namespace: "infra",
				parentRefs: []gatewayv1.ParentReference{{Name: "edge"}},
				parents:    []gatewayv1.RouteParentStatus{acceptedStatus(gatewayv1.ParentReference{Name: "edge", SectionName: section("http")}, metav1.ConditionFalse)},
			},
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.route.attachesTo(tt.gw, ctx)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func gatewayAllowingListenerSets(from gatewayv1.FromNamespaces, selector *metav1.LabelSelector) *gatewayv1.Gateway {
	gw := testGateway(httpListener("http", 80))
	gw.Spec.AllowedListeners = &gatewayv1.AllowedListeners{Namespaces: &gatewayv1.ListenerNamespaces{From: &from, Selector: selector}}
	return gw
}

// testListenerSet is a ListenerSet in team-a whose parentRef names the edge
// Gateway in infra and whose one listener, "extra" on port 8080, keeps the
// default allowedRoutes.
func testListenerSet(name string) *gatewayv1.ListenerSet {
	infra := gatewayv1.Namespace("infra")
	ls := &gatewayv1.ListenerSet{}
	ls.Name = name
	ls.Namespace = "team-a"
	ls.Spec.ParentRef = gatewayv1.ParentGatewayReference{Name: "edge", Namespace: &infra}
	ls.Spec.Listeners = []gatewayv1.ListenerEntry{{Name: "extra", Protocol: gatewayv1.HTTPProtocolType, Port: 8080}}
	return ls
}

func listenerSetRef(name string) gatewayv1.ParentReference {
	kind := gatewayv1.Kind("ListenerSet")
	return gatewayv1.ParentReference{Kind: &kind, Name: gatewayv1.ObjectName(name)}
}

func TestGatewayRouteAttachesToThroughListenerSet(t *testing.T) {
	nsLabels := map[string]map[string]string{"team-a": {"listeners": "true"}}
	listenerSelector := &metav1.LabelSelector{MatchLabels: map[string]string{"listeners": "true"}}
	section := func(s string) *gatewayv1.SectionName { v := gatewayv1.SectionName(s); return &v }
	group := func(s string) *gatewayv1.Group { v := gatewayv1.Group(s); return &v }

	rejected := testListenerSet("rejected")
	rejected.Status.Conditions = []metav1.Condition{{Type: "Accepted", Status: metav1.ConditionFalse}}
	otherParent := testListenerSet("other-parent")
	otherParent.Spec.ParentRef.Name = "other"
	infraSet := testListenerSet("infra-set")
	infraSet.Namespace = "infra"
	infraSet.Spec.ParentRef.Namespace = nil
	sets := map[string]*gatewayv1.ListenerSet{}
	for _, ls := range []*gatewayv1.ListenerSet{testListenerSet("extra"), rejected, otherParent, infraSet} {
		sets[ls.Namespace+"/"+ls.Name] = ls
	}
	ctx := gatewayAttachmentContext{
		namespaceLabels: func(ns string) (map[string]string, error) { return nsLabels[ns], nil },
		listenerSet: func(ns, name string) (*gatewayv1.ListenerSet, error) {
			return sets[ns+"/"+name], nil
		},
	}
	teamARoute := func(refs ...gatewayv1.ParentReference) gatewayRoute {
		return gatewayRoute{kind: "HTTPRoute", namespace: "team-a", parentRefs: refs}
	}

	// Synthetic: the Gateway API v1.7.0 ListenerSet and allowedListeners rules.
	tests := []struct {
		name  string
		gw    *gatewayv1.Gateway
		route gatewayRoute
		want  bool
	}{
		{"allowedListeners defaults to None", testGateway(httpListener("http", 80)), teamARoute(listenerSetRef("extra")), false},
		{"From None", gatewayAllowingListenerSets(gatewayv1.NamespacesFromNone, nil), teamARoute(listenerSetRef("extra")), false},
		{"From All", gatewayAllowingListenerSets(gatewayv1.NamespacesFromAll, nil), teamARoute(listenerSetRef("extra")), true},
		{"From Same rejects a ListenerSet in another namespace", gatewayAllowingListenerSets(gatewayv1.NamespacesFromSame, nil), teamARoute(listenerSetRef("extra")), false},
		{"From Selector admits a labelled namespace", gatewayAllowingListenerSets(gatewayv1.NamespacesFromSelector, listenerSelector), teamARoute(listenerSetRef("extra")), true},
		{
			name:  "From Same admits a ListenerSet in the Gateway's namespace",
			gw:    gatewayAllowingListenerSets(gatewayv1.NamespacesFromSame, nil),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "infra", parentRefs: []gatewayv1.ParentReference{listenerSetRef("infra-set")}},
			want:  true,
		},
		{
			name: "empty group defaults to the Gateway API group",
			gw:   gatewayAllowingListenerSets(gatewayv1.NamespacesFromAll, nil),
			route: func() gatewayRoute {
				ref := listenerSetRef("extra")
				ref.Group = group("")
				return teamARoute(ref)
			}(),
			want: true,
		},
		{
			name: "ListenerSet of another group",
			gw:   gatewayAllowingListenerSets(gatewayv1.NamespacesFromAll, nil),
			route: func() gatewayRoute {
				ref := listenerSetRef("extra")
				ref.Group = group("example.com")
				return teamARoute(ref)
			}(),
			want: false,
		},
		{"ListenerSet that does not exist", gatewayAllowingListenerSets(gatewayv1.NamespacesFromAll, nil), teamARoute(listenerSetRef("missing")), false},
		{"ListenerSet attached to another Gateway", gatewayAllowingListenerSets(gatewayv1.NamespacesFromAll, nil), teamARoute(listenerSetRef("other-parent")), false},
		{"controller rejected the ListenerSet", gatewayAllowingListenerSets(gatewayv1.NamespacesFromAll, nil), teamARoute(listenerSetRef("rejected")), false},
		{
			name: "sectionName names the ListenerSet's listener",
			gw:   gatewayAllowingListenerSets(gatewayv1.NamespacesFromAll, nil),
			route: func() gatewayRoute {
				ref := listenerSetRef("extra")
				ref.SectionName = section("extra")
				return teamARoute(ref)
			}(),
			want: true,
		},
		{
			name: "sectionName names only a Gateway listener",
			gw:   gatewayAllowingListenerSets(gatewayv1.NamespacesFromAll, nil),
			route: func() gatewayRoute {
				ref := listenerSetRef("extra")
				ref.SectionName = section("http")
				return teamARoute(ref)
			}(),
			want: false,
		},
		{
			// The ListenerSet's listener admits routes from the ListenerSet's
			// namespace (team-a), not the Gateway's (infra).
			name:  "listener allowedRoutes Same is the ListenerSet's namespace",
			gw:    gatewayAllowingListenerSets(gatewayv1.NamespacesFromAll, nil),
			route: gatewayRoute{kind: "HTTPRoute", namespace: "infra", parentRefs: []gatewayv1.ParentReference{{Kind: listenerSetRef("").Kind, Name: "extra", Namespace: refTo(gatewayv1.Namespace("team-a"))}}},
			want:  false,
		},
		{
			name: "controller accepted the route on the ListenerSet",
			gw:   gatewayAllowingListenerSets(gatewayv1.NamespacesFromAll, nil),
			route: gatewayRoute{
				kind: "TCPRoute", namespace: "team-a",
				parentRefs: []gatewayv1.ParentReference{listenerSetRef("extra")},
				parents:    []gatewayv1.RouteParentStatus{acceptedStatus(listenerSetRef("extra"), metav1.ConditionTrue)},
			},
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.route.attachesTo(tt.gw, ctx)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestGatewayRouteAttachesToNamespaceLookupError(t *testing.T) {
	selector := &metav1.LabelSelector{MatchLabels: map[string]string{"a": "b"}}
	gw := testGateway(fromNamespaces(httpListener("http", 80), gatewayv1.NamespacesFromSelector, selector))
	route := gatewayRoute{kind: "HTTPRoute", namespace: "team-a", parentRefs: []gatewayv1.ParentReference{edgeRef()}}
	_, err := route.attachesTo(gw, gatewayAttachmentContext{
		namespaceLabels: func(string) (map[string]string, error) { return nil, errors.New("forbidden") },
	})
	assert.Error(t, err)
}

func TestListenerAllowsRouteKind(t *testing.T) {
	passthrough := gatewayv1.TLSModePassthrough
	tests := []struct {
		listener gatewayv1.Listener
		kind     string
		want     bool
	}{
		{gatewayv1.Listener{Protocol: gatewayv1.HTTPSProtocolType}, "GRPCRoute", true},
		{gatewayv1.Listener{Protocol: gatewayv1.HTTPSProtocolType}, "TLSRoute", false},
		{gatewayv1.Listener{Protocol: gatewayv1.TLSProtocolType}, "TLSRoute", true},
		{gatewayv1.Listener{Protocol: gatewayv1.TLSProtocolType}, "TCPRoute", true},
		{gatewayv1.Listener{Protocol: gatewayv1.TLSProtocolType, TLS: &gatewayv1.ListenerTLSConfig{Mode: &passthrough}}, "TCPRoute", false},
		{gatewayv1.Listener{Protocol: gatewayv1.TCPProtocolType}, "TCPRoute", true},
		{gatewayv1.Listener{Protocol: gatewayv1.TCPProtocolType}, "UDPRoute", false},
		{gatewayv1.Listener{Protocol: gatewayv1.UDPProtocolType}, "UDPRoute", true},
		// implementation-specific protocol: any kind may attach
		{gatewayv1.Listener{Protocol: "example.com/PROXY"}, "HTTPRoute", true},
		// explicit kind in another group does not match the Gateway API kind
		{gatewayv1.Listener{Protocol: gatewayv1.HTTPProtocolType, AllowedRoutes: &gatewayv1.AllowedRoutes{Kinds: []gatewayv1.RouteGroupKind{{Group: refTo(gatewayv1.Group("example.com")), Kind: "HTTPRoute"}}}}, "HTTPRoute", false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, listenerAllowsRouteKind(&tt.listener, tt.kind), "%s on %s", tt.kind, tt.listener.Protocol)
	}
}

func TestHostnamesIntersect(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"app.example.com", "app.example.com", true},
		{"App.Example.com", "app.example.com", true},
		{"*.example.com", "app.example.com", true},
		{"*.example.com", "a.b.example.com", true},
		{"*.example.com", "example.com", false},
		{"app.example.com", "*.example.com", true},
		{"*.example.com", "*.foo.example.com", true},
		{"app.example.com", "web.example.com", false},
		{"*.example.com", "app.example.org", false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, hostnamesIntersect(tt.a, tt.b), "%s vs %s", tt.a, tt.b)
	}
}

func TestGatewayRouteBackendServiceKeys(t *testing.T) {
	grant := &gatewayv1.ReferenceGrant{}
	grant.Namespace = "team-a"
	grant.Spec.From = []gatewayv1.ReferenceGrantFrom{{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Namespace: "infra"}}
	grant.Spec.To = []gatewayv1.ReferenceGrantTo{{Group: "", Kind: "Service", Name: refTo(gatewayv1.ObjectName("granted"))}}
	openGrant := &gatewayv1.ReferenceGrant{}
	openGrant.Namespace = "team-c"
	openGrant.Spec.From = []gatewayv1.ReferenceGrantFrom{{Group: "gateway.networking.k8s.io", Kind: "HTTPRoute", Namespace: "infra"}}
	openGrant.Spec.To = []gatewayv1.ReferenceGrantTo{{Group: "", Kind: "Service"}}

	ns := func(s string) *gatewayv1.Namespace { v := gatewayv1.Namespace(s); return &v }
	backends := []gatewayv1.BackendObjectReference{
		{Name: "local"},
		{Name: "granted", Namespace: ns("team-a")},
		{Name: "not-named-in-grant", Namespace: ns("team-a")},
		{Name: "no-grant", Namespace: ns("team-b")},
		{Name: "any", Namespace: ns("team-c")},
		{Name: "bucket", Group: refTo(gatewayv1.Group("storage.example.com")), Kind: refTo(gatewayv1.Kind("Bucket"))},
	}
	ctx := gatewayAttachmentContext{
		referenceGrants: func() ([]*gatewayv1.ReferenceGrant, error) {
			return []*gatewayv1.ReferenceGrant{grant, openGrant}, nil
		},
	}

	keys := map[serviceKey]struct{}{}
	require.NoError(t, gatewayRoute{kind: "HTTPRoute", namespace: "infra", backendRefs: backends}.backendServiceKeys(keys, ctx))
	assert.Equal(t, map[serviceKey]struct{}{
		{"infra", "local"}:    {},
		{"team-a", "granted"}: {},
		{"team-c", "any"}:     {},
	}, keys)

	// The grants only cover HTTPRoutes: a GRPCRoute gets the local backend only.
	keys = map[serviceKey]struct{}{}
	require.NoError(t, gatewayRoute{kind: "GRPCRoute", namespace: "infra", backendRefs: backends}.backendServiceKeys(keys, ctx))
	assert.Equal(t, map[serviceKey]struct{}{{"infra", "local"}: {}}, keys)

	// Same-namespace backends never read ReferenceGrants.
	keys = map[serviceKey]struct{}{}
	require.NoError(t, gatewayRoute{kind: "HTTPRoute", namespace: "infra", backendRefs: backends[:1]}.backendServiceKeys(keys, gatewayAttachmentContext{
		referenceGrants: func() ([]*gatewayv1.ReferenceGrant, error) { return nil, errors.New("must not be called") },
	}))
	assert.Len(t, keys, 1)
}

func refTo[T any](v T) *T { return &v }
