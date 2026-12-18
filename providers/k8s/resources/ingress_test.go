// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"go.mondoo.com/mql/utils/syncx"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func ingressBackendsIngress(t *testing.T, name string) *mqlK8sIngress {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/ingress_backends.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn

	r, err := NewResource(runtime, "k8s.ingress", map[string]*llx.RawData{
		"name":      llx.StringData(name),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	return r.(*mqlK8sIngress)
}

func TestIngressDefaultBackend(t *testing.T) {
	// Measured: the fixture applied to minikube, Kubernetes v1.37.0, 2026-12-03.
	ing := ingressBackendsIngress(t, "with-default")
	db := ing.GetDefaultBackend()
	require.NoError(t, db.Error)
	require.NotNil(t, db.Data)
	assert.Equal(t, "ingress:prod:with-default/defaultBackend/service", db.Data.Id.Data)

	svcBackend := db.Data.GetService().Data
	assert.Equal(t, "web-svc", svcBackend.Name.Data)
	assert.Equal(t, "http", svcBackend.PortName.Data)
	assert.Equal(t, int64(0), svcBackend.PortNumber.Data)

	svc := svcBackend.GetService()
	require.NoError(t, svc.Error)
	require.NotNil(t, svc.Data)
	assert.Equal(t, "web-svc", svc.Data.Name.Data)
	assert.Equal(t, "prod", svc.Data.Namespace.Data)

	// Measured: same cluster; an Ingress without spec.defaultBackend.
	none := ingressBackendsIngress(t, "no-default").GetDefaultBackend()
	require.NoError(t, none.Error)
	assert.Nil(t, none.Data)
	assert.True(t, none.IsNull())
}

func TestIngressServiceBackendService(t *testing.T) {
	ing := ingressBackendsIngress(t, "with-default")
	rules := ing.GetRules()
	require.NoError(t, rules.Error)
	require.Len(t, rules.Data, 1)
	paths := rules.Data[0].(*mqlK8sIngressrule).GetHttpPaths().Data
	require.Len(t, paths, 2)

	// Measured: other-svc exists only in staging, so the prod Ingress's backend
	// resolves to no Service rather than to the one in another namespace.
	crossNs := paths[0].(*mqlK8sIngresshttprulepath).GetBackend().Data.GetService().Data
	assert.Equal(t, "other-svc", crossNs.Name.Data)
	svc := crossNs.GetService()
	require.NoError(t, svc.Error)
	assert.Nil(t, svc.Data)
	assert.True(t, svc.IsNull())

	// Measured: a resource backend names no Service.
	res := paths[1].(*mqlK8sIngresshttprulepath).GetBackend().Data
	assert.Equal(t, "StorageBucket", res.GetResourceRef().Data.Kind.Data)
	svc = res.GetService().Data.GetService()
	require.NoError(t, svc.Error)
	assert.Nil(t, svc.Data)
}

// Synthetic: an ingress controller publishes its Service's address in the
// Ingress status; the Service lives in the controller's own namespace.
func TestIngressControllerServices(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/load_balancer_services.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	controllerServices := func(name string) *plugin.TValue[[]any] {
		obj, err := NewResource(runtime, "k8s.ingress", map[string]*llx.RawData{
			"name":      llx.StringData(name),
			"namespace": llx.StringData("app"),
		})
		require.NoError(t, err)
		return obj.(*mqlK8sIngress).GetControllerServices()
	}

	assert.Equal(t, []string{"ingress-nginx/ingress-nginx-controller"}, namespacedNames(t, controllerServices("web")))
	assert.Equal(t, []string{"ingress-system/ingress-lb"}, namespacedNames(t, controllerServices("by-hostname")))
	assert.Equal(t, []string{"metal/ingress-metal"}, namespacedNames(t, controllerServices("by-external-ip")))
	assert.Equal(t, []string{}, namespacedNames(t, controllerServices("pending")))
}

func ingressClassResolutionIngress(t *testing.T, name string) *mqlK8sIngress {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/ingress_class_resolution.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn

	r, err := NewResource(runtime, "k8s.ingress", map[string]*llx.RawData{
		"name":      llx.StringData(name),
		"namespace": llx.StringData("prod"),
	})
	require.NoError(t, err)
	return r.(*mqlK8sIngress)
}

func TestIngressIngressClass(t *testing.T) {
	// Synthetic: each Ingress in the fixture names its class a different way.
	cases := []struct {
		ingress   string
		className string // "" means null
		isDefault bool
	}{
		{ingress: "spec-class", className: "nginx"},
		{ingress: "legacy-annotation", className: "nginx"},
		{ingress: "legacy-annotation-missing-class", className: ""},
		{ingress: "no-class", className: "traefik", isDefault: true},
	}
	for _, tc := range cases {
		t.Run(tc.ingress, func(t *testing.T) {
			ing := ingressClassResolutionIngress(t, tc.ingress)
			ic := ing.GetIngressClass()
			require.NoError(t, ic.Error)
			if tc.className == "" {
				assert.Nil(t, ic.Data)
				assert.True(t, ic.IsNull())
				return
			}
			require.NotNil(t, ic.Data)
			assert.Equal(t, tc.className, ic.Data.Name.Data)
			assert.Equal(t, tc.isDefault, ic.Data.IsDefault.Data)
		})
	}

	// ingressClassName reports only the spec field.
	name := ingressClassResolutionIngress(t, "legacy-annotation").GetIngressClassName()
	require.NoError(t, name.Error)
	assert.True(t, name.IsNull())
}

func TestResolveIngressClassName(t *testing.T) {
	class := func(name string, annotations map[string]string) *networkingv1.IngressClass {
		return &networkingv1.IngressClass{ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: annotations}}
	}
	def := map[string]string{networkingv1.AnnotationIsDefaultIngressClass: "true"}
	nginx := class("nginx", nil)
	traefik := class("traefik", def)
	haproxy := class("haproxy", def)
	notDefault := class("contour", map[string]string{networkingv1.AnnotationIsDefaultIngressClass: "True"})

	specName := "nginx"
	emptyName := ""
	cases := []struct {
		name        string
		className   *string
		annotations map[string]string
		classes     []*networkingv1.IngressClass
		want        string
	}{
		// Synthetic: spec.ingressClassName wins over the annotation and the default.
		{name: "spec name", className: &specName, annotations: map[string]string{"kubernetes.io/ingress.class": "traefik"}, classes: []*networkingv1.IngressClass{nginx, traefik}, want: "nginx"},
		// Synthetic: legacy annotation names an existing class.
		{name: "annotation only", annotations: map[string]string{"kubernetes.io/ingress.class": "nginx"}, classes: []*networkingv1.IngressClass{nginx, traefik}, want: "nginx"},
		// Synthetic: legacy annotation names no existing class; the default does not apply.
		{name: "annotation for missing class", annotations: map[string]string{"kubernetes.io/ingress.class": "istio"}, classes: []*networkingv1.IngressClass{nginx, traefik}, want: ""},
		// Synthetic: no class named, one IngressClass marked default.
		{name: "default class only", classes: []*networkingv1.IngressClass{nginx, traefik}, want: "traefik"},
		// Synthetic: an empty spec name counts as unset.
		{name: "empty spec name", className: &emptyName, classes: []*networkingv1.IngressClass{nginx, traefik}, want: "traefik"},
		// Synthetic: two classes marked default, the API server picks none.
		{name: "two defaults", classes: []*networkingv1.IngressClass{traefik, haproxy}, want: ""},
		// Synthetic: only the exact value "true" marks a default.
		{name: "non-exact default value", classes: []*networkingv1.IngressClass{nginx, notDefault}, want: ""},
		// Synthetic: nothing names a class and none is default.
		{name: "nothing", classes: []*networkingv1.IngressClass{nginx}, want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ing := &networkingv1.Ingress{
				ObjectMeta: metav1.ObjectMeta{Annotations: tc.annotations},
				Spec:       networkingv1.IngressSpec{IngressClassName: tc.className},
			}
			assert.Equal(t, tc.want, resolveIngressClassName(ing, tc.classes))
		})
	}
}
