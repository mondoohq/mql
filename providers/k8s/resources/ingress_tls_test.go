// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
	networkingv1 "k8s.io/api/networking/v1"
)

// tlsSecret builds a k8s.secret whose certificates field is already resolved,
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
	secrets := []any{
		ingressTLSSecret(t, runtime, "tls-broken", nil, errors.New("certificate has invalid pem data")),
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
	require.NoError(t, err, "one bad certificate must not fail the whole tls field")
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
