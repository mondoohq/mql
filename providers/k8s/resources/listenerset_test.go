// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

func listenerSetsFromManifest(t *testing.T) map[string]*mqlK8sListenerSet {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
	}, manifest.WithManifestFile("testdata/listenerset.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}

	obj, err := CreateResource(runtime, "k8s", nil)
	require.NoError(t, err)
	list := obj.(*mqlK8s).GetListenerSets()
	require.NoError(t, list.Error)

	out := map[string]*mqlK8sListenerSet{}
	for _, x := range list.Data {
		ls := x.(*mqlK8sListenerSet)
		out[ls.Namespace.Data+"/"+ls.Name.Data] = ls
	}
	return out
}

func TestListenerSetFields(t *testing.T) {
	sets := listenerSetsFromManifest(t)
	require.Len(t, sets, 3)

	ls := sets["team-a/team-a-https"]
	require.NotNil(t, ls)
	listeners := ls.GetListeners()
	require.NoError(t, listeners.Error)
	require.Len(t, listeners.Data, 1)
	l := listeners.Data[0].(map[string]any)
	assert.Equal(t, "a.example.com", l["hostname"])
	assert.Equal(t, "HTTPS", l["protocol"])
	assert.EqualValues(t, 443, l["port"])
	assert.Equal(t, "Terminate", l["tls"].(map[string]any)["mode"])
}

func TestListenerSetGateway(t *testing.T) {
	sets := listenerSetsFromManifest(t)

	// parentRef.namespace names the Gateway's namespace, not the
	// ListenerSet's, even though a Gateway of the same name exists there.
	gw := sets["team-a/team-a-https"].GetGateway()
	require.NoError(t, gw.Error)
	require.NotNil(t, gw.Data)
	assert.Equal(t, "infra", gw.Data.Namespace.Data)

	// Without parentRef.namespace the Gateway is in the ListenerSet's namespace.
	local := sets["team-a/local"].GetGateway()
	require.NoError(t, local.Error)
	require.NotNil(t, local.Data)
	assert.Equal(t, "team-a", local.Data.Namespace.Data)

	assertNull(t, sets["team-a/other-parent"].GetGateway(), "gateway")
}

func TestListenerSetParentGateway(t *testing.T) {
	group := gatewayv1.Group(gatewayv1.GroupName)
	otherGroup := gatewayv1.Group("example.com")
	emptyGroup := gatewayv1.Group("")
	gatewayKind := gatewayv1.Kind("Gateway")
	otherKind := gatewayv1.Kind("Proxy")
	infra := gatewayv1.Namespace("infra")

	// Synthetic: the defaulting rules of ParentGatewayReference.
	cases := []struct {
		name          string
		ref           gatewayv1.ParentGatewayReference
		wantNamespace string
		wantName      string
		wantOK        bool
	}{
		{"defaults", gatewayv1.ParentGatewayReference{Name: "gw"}, "apps", "gw", true},
		{"explicit group, kind and namespace", gatewayv1.ParentGatewayReference{Group: &group, Kind: &gatewayKind, Name: "gw", Namespace: &infra}, "infra", "gw", true},
		{"empty group", gatewayv1.ParentGatewayReference{Group: &emptyGroup, Name: "gw"}, "apps", "gw", true},
		{"other group", gatewayv1.ParentGatewayReference{Group: &otherGroup, Name: "gw"}, "", "", false},
		{"other kind", gatewayv1.ParentGatewayReference{Kind: &otherKind, Name: "gw"}, "", "", false},
		{"no name", gatewayv1.ParentGatewayReference{}, "apps", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ls := &gatewayv1.ListenerSet{
				ObjectMeta: metav1.ObjectMeta{Name: "ls", Namespace: "apps"},
				Spec:       gatewayv1.ListenerSetSpec{ParentRef: tc.ref},
			}
			namespace, name, ok := listenerSetParentGateway(ls)
			assert.Equal(t, tc.wantOK, ok)
			if tc.wantOK {
				assert.Equal(t, tc.wantNamespace, namespace)
				assert.Equal(t, tc.wantName, name)
			}
		})
	}
}
