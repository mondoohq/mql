// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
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

// ingressTLSSecret builds a k8s.secret whose certificates field is already resolved,
// so getTLS reads it without needing the core provider's shared certificate
// resource.
func ingressTLSSecret(t *testing.T, runtime *plugin.Runtime, name string, certs []any, certErr error) *mqlK8sSecret {
	t.Helper()
	r, err := CreateResource(runtime, "k8s.secret", map[string]*llx.RawData{
		"id":        llx.StringData("secret:default:" + name),
		"name":      llx.StringData(name),
		"namespace": llx.StringData("default"),
	})
	require.NoError(t, err)
	s := r.(*mqlK8sSecret)
	s.Certificates = plugin.TValue[[]any]{Data: certs, Error: certErr, State: plugin.StateIsSet}
	return s
}

// TestGetTLSListsEveryEntry pins that tls lists each spec.tls entry as
// written, whether or not its Secret resolves to a readable certificate.
//
// getTLS used to drop an entry whose Secret was missing or whose tls.crt could
// not be read, so a manifest scan, which carries no Secrets, reported `tls: []`
// while tlsHosts listed the hosts of the same entries.
func TestGetTLSListsEveryEntry(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}

	// Synthetic: one Secret per way an entry's certificate can be (un)readable.
	// k8s.secret.certificates skips PEM blocks that do not parse, so a tls.crt
	// that holds no parseable certificate resolves to no certificates, no error.
	secrets := []any{
		ingressTLSSecret(t, runtime, "tls-broken", nil, nil),
		ingressTLSSecret(t, runtime, "tls-good", []any{"cert"}, nil),
		ingressTLSSecret(t, runtime, "tls-empty", nil, nil),
	}
	getSecrets := func() *plugin.TValue[[]any] {
		return &plugin.TValue[[]any]{Data: secrets, State: plugin.StateIsSet}
	}

	ing := &networkingv1.Ingress{
		Name: "mixed", Namespace: "default",
		Spec: networkingv1.IngressSpec{
			TLS: []networkingv1.IngressTLS{
				{Hosts: []string{"broken.example.com"}, SecretName: "tls-broken"},
				{Hosts: []string{"good.example.com"}, SecretName: "tls-good"},
				{Hosts: []string{"empty.example.com"}, SecretName: "tls-empty"},
				{Hosts: []string{"absent.example.com"}, SecretName: "tls-absent"},
				{SecretName: "tls-absent"},
				{Hosts: []string{"www.good.example.com"}, SecretName: "tls-good"},
				{Hosts: []string{"default-cert.example.com"}},
			},
		},
	}

	out, err := getTLS(ing, "ingress:default:mixed", runtime, getSecrets)
	require.NoError(t, err, "an unparseable certificate must not fail the whole tls field")
	require.Len(t, out, 7, "every spec.tls entry is listed")

	type want struct {
		hosts      []any
		secretName string
		certs      []any
		secret     string // name of the resolved Secret, "" for null
	}
	wants := []want{
		// Secret exists, tls.crt does not parse: entry kept, no certificates.
		{[]any{"broken.example.com"}, "tls-broken", []any{}, "tls-broken"},
		// Secret resolves to a certificate: unchanged.
		{[]any{"good.example.com"}, "tls-good", []any{"cert"}, "tls-good"},
		// Secret exists but holds no certificate (not of type kubernetes.io/tls).
		{[]any{"empty.example.com"}, "tls-empty", []any{}, "tls-empty"},
		// Secret absent, as in a manifest scan.
		{[]any{"absent.example.com"}, "tls-absent", []any{}, ""},
		// No hosts: a catch-all entry, Secret absent.
		{[]any{}, "tls-absent", []any{}, ""},
		// A second entry naming the same Secret as an earlier one.
		{[]any{"www.good.example.com"}, "tls-good", []any{"cert"}, "tls-good"},
		// No secretName: the controller's default certificate.
		{[]any{"default-cert.example.com"}, "", []any{}, ""},
	}

	ids := map[string]bool{}
	for i, w := range wants {
		entry := out[i].(*mqlK8sIngresstls)
		assert.Equal(t, w.hosts, entry.Hosts.Data, "entry %d hosts", i)
		assert.Equal(t, w.secretName, entry.SecretName.Data, "entry %d secretName", i)
		assert.Equal(t, w.certs, entry.Certificates.Data, "entry %d certificates", i)

		secret := entry.GetSecret()
		require.NoError(t, secret.Error)
		if w.secret == "" {
			assert.Nil(t, secret.Data, "entry %d secret", i)
			assert.True(t, secret.IsNull(), "entry %d secret is null", i)
		} else {
			require.NotNil(t, secret.Data, "entry %d secret", i)
			assert.Equal(t, w.secret, secret.Data.Name.Data, "entry %d secret", i)
		}

		assert.False(t, ids[entry.Id.Data], "entry %d id %q is unique", i, entry.Id.Data)
		ids[entry.Id.Data] = true
	}
}

// TestGetTLSCertificateReadError pins that a Secret whose certificates cannot
// be read fails the tls field instead of reading as "no certificates".
//
// getTLS used to log the error and list the entry with no certificates, so
// when the network provider that builds network.certificate was shut down
// mid-scan (rpc error: code = Unavailable desc = error reading from server:
// EOF), every certificate check on the Ingress passed or was skipped.
func TestGetTLSCertificateReadError(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}

	// Synthetic: the certificates field fails the way it did when the network
	// provider was gone; no test target reproduces that on demand.
	readErr := errors.New("rpc error: code = Unavailable desc = error reading from server: EOF")
	secrets := []any{
		ingressTLSSecret(t, runtime, "tls-good", []any{"cert"}, nil),
		ingressTLSSecret(t, runtime, "tls-unreadable", nil, readErr),
	}
	getSecrets := func() *plugin.TValue[[]any] {
		return &plugin.TValue[[]any]{Data: secrets, State: plugin.StateIsSet}
	}
	ing := &networkingv1.Ingress{
		Name: "shop", Namespace: "default",
		Spec: networkingv1.IngressSpec{TLS: []networkingv1.IngressTLS{
			{Hosts: []string{"good.example.com"}, SecretName: "tls-good"},
			{Hosts: []string{"shop.example.com"}, SecretName: "tls-unreadable"},
		}},
	}

	out, err := getTLS(ing, "ingress:default:shop", runtime, getSecrets)
	require.Error(t, err)
	assert.ErrorIs(t, err, readErr)
	assert.Contains(t, err.Error(), "default/tls-unreadable")
	assert.Nil(t, out)
}

// TestGetTLSSecretsListError pins that a failed Secrets list keeps its error
// kind, so a refusal under structured errors stays Forbidden (ADR 046).
func TestGetTLSSecretsListError(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}

	// Synthetic: a refused Secrets list as the connection classifies it with
	// structured errors on; the v13 path gets an empty list instead.
	refusal := llx.Forbidden(errors.New(`secrets is forbidden: User "scanner" cannot list resource "secrets"`))
	getSecrets := func() *plugin.TValue[[]any] {
		return &plugin.TValue[[]any]{Error: refusal, State: plugin.StateIsSet}
	}
	ing := &networkingv1.Ingress{
		Name: "shop", Namespace: "default",
		Spec: networkingv1.IngressSpec{TLS: []networkingv1.IngressTLS{
			{Hosts: []string{"shop.example.com"}, SecretName: "tls-shop"},
		}},
	}

	_, err := getTLS(ing, "ingress:default:shop", runtime, getSecrets)
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden), "kind lost: %v", err)
}

// TestGetTLSNoEntries keeps the empty case explicit: an Ingress without TLS
// yields an empty list and no error.
func TestGetTLSNoEntries(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	getSecrets := func() *plugin.TValue[[]any] {
		return &plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
	}
	ing := &networkingv1.Ingress{Name: "none", Namespace: "default"}

	out, err := getTLS(ing, "ingress:default:none", runtime, getSecrets)
	require.NoError(t, err)
	assert.Empty(t, out)
}

// tlsHosts reads the spec alone, so an entry whose Secret is absent, as in a
// manifest scan or without permission to read Secrets, still lists its hosts.
func TestIngressTLSHosts(t *testing.T) {
	ing := &networkingv1.Ingress{Spec: networkingv1.IngressSpec{TLS: []networkingv1.IngressTLS{
		{Hosts: []string{"shop.example.com", "www.shop.example.com"}, SecretName: "missing"},
		{Hosts: []string{"shop.example.com", ""}, SecretName: "other"},
		{SecretName: "no-hosts"},
	}}}
	assert.Equal(t, []any{"shop.example.com", "www.shop.example.com"}, ingressTLSHosts(ing))
	assert.Equal(t, []any{}, ingressTLSHosts(&networkingv1.Ingress{}))
}
