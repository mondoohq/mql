// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fastly/go-fastly/v10/fastly"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// tlsAPIServer serves canned JSON:API bodies by path, standing in for the
// Fastly TLS endpoints.
func tlsAPIServer(t *testing.T, bodies map[string]string) *fastly.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := bodies[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.api+json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	client, err := fastly.NewClientForEndpoint("test-token", srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// TestDecodeTLSConfigurations decodes a /tls/configurations page through the
// SDK. Synthetic: the body follows the example in the Fastly API reference; no
// live account was available. A mistyped attribute tag would leave
// tlsProtocols empty, reading as "no TLS version accepted".
func TestDecodeTLSConfigurations(t *testing.T) {
	client := tlsAPIServer(t, map[string]string{
		"/tls/configurations": `{"data":[
			{"id":"t7CguUGZzb2W9Euo5FoKa","type":"tls_configuration","attributes":{
				"created_at":"2020-05-07T20:48:13.000Z","updated_at":"2020-05-08T10:00:00.000Z",
				"default":true,"bulk":false,"name":"Default TLS configuration",
				"http_protocols":["http/1.1","http/2"],"tls_protocols":["1.2","1.3"]},
				"relationships":{"dns_records":{"data":[{"id":"a.example","type":"dns_record"}]}}},
			{"id":"legacy","type":"tls_configuration","attributes":{
				"default":false,"bulk":true,"name":"Legacy clients",
				"http_protocols":["http/1.1"],"tls_protocols":["1.0","1.1","1.2"]}}
		]}`,
	})

	got, err := client.ListCustomTLSConfigurations(&fastly.ListCustomTLSConfigurationsInput{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2", len(got))
	}

	def := got[0]
	if def.ID != "t7CguUGZzb2W9Euo5FoKa" || def.Name != "Default TLS configuration" {
		t.Errorf("id/name = %q/%q", def.ID, def.Name)
	}
	if !def.Default || def.Bulk {
		t.Errorf("default/bulk = %v/%v, want true/false", def.Default, def.Bulk)
	}
	assertStrings(t, "tlsProtocols", def.TLSProtocols, []string{"1.2", "1.3"})
	assertStrings(t, "httpProtocols", def.HTTPProtocols, []string{"http/1.1", "http/2"})
	if def.CreatedAt == nil || def.CreatedAt.Year() != 2020 {
		t.Errorf("createdAt = %v", def.CreatedAt)
	}

	legacy := got[1]
	if legacy.Default || !legacy.Bulk {
		t.Errorf("legacy default/bulk = %v/%v, want false/true", legacy.Default, legacy.Bulk)
	}
	assertStrings(t, "legacy tlsProtocols", legacy.TLSProtocols, []string{"1.0", "1.1", "1.2"})
	// Synthetic: absent timestamps decode as nil, so the field reads null, not year 1.
	if legacy.CreatedAt != nil {
		t.Errorf("legacy createdAt = %v, want nil", legacy.CreatedAt)
	}
}

// TestDecodeTLSConfigurationRelation checks that an activation and a
// subscription carry the ID of their TLS configuration when the configuration
// is only referenced, not included, in the response. The configuration
// accessors rely on this to resolve against the cached configuration list.
// Synthetic: bodies follow the Fastly API reference examples.
func TestDecodeTLSConfigurationRelation(t *testing.T) {
	client := tlsAPIServer(t, map[string]string{
		"/tls/activations": `{"data":[
			{"id":"act1","type":"tls_activation","attributes":{"created_at":"2021-01-01T00:00:00.000Z"},
			 "relationships":{
				"tls_certificate":{"data":{"id":"cert1","type":"tls_certificate"}},
				"tls_configuration":{"data":{"id":"t7CguUGZzb2W9Euo5FoKa","type":"tls_configuration"}},
				"tls_domain":{"data":{"id":"www.example.com","type":"tls_domain"}}}},
			{"id":"act2","type":"tls_activation","attributes":{}}
		]}`,
		"/tls/subscriptions": `{"data":[
			{"id":"sub1","type":"tls_subscription","attributes":{"state":"issued","certificate_authority":"lets-encrypt"},
			 "relationships":{
				"tls_configuration":{"data":{"id":"legacy","type":"tls_configuration"}},
				"common_name":{"data":{"id":"www.example.com","type":"tls_domain"}}}}
		]}`,
	})

	acts, err := client.ListTLSActivations(&fastly.ListTLSActivationsInput{Include: "tls_certificate,tls_domain"})
	if err != nil {
		t.Fatal(err)
	}
	if len(acts) != 2 {
		t.Fatalf("activations = %d, want 2", len(acts))
	}
	if got := tlsConfigurationID(acts[0].Configuration); got != "t7CguUGZzb2W9Euo5FoKa" {
		t.Errorf("activation configuration = %q", got)
	}
	// Synthetic: an activation without the relation resolves to no configuration.
	if got := tlsConfigurationID(acts[1].Configuration); got != "" {
		t.Errorf("activation without relation = %q, want empty", got)
	}

	subs, err := client.ListTLSSubscriptions(&fastly.ListTLSSubscriptionsInput{})
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 1 {
		t.Fatalf("subscriptions = %d, want 1", len(subs))
	}
	if got := tlsConfigurationID(subs[0].Configuration); got != "legacy" {
		t.Errorf("subscription configuration = %q", got)
	}
}

// TestFindTLSConfiguration resolves a configuration by ID from the cached list.
// Synthetic: no target showed this.
func TestFindTLSConfiguration(t *testing.T) {
	cfg := func(id string) *mqlFastlyTlsConfiguration {
		return &mqlFastlyTlsConfiguration{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
	}
	a, b := cfg("a"), cfg("b")
	list := []any{a, "not a configuration", b}

	if got := findTLSConfiguration(list, "b"); got != b {
		t.Errorf("find b = %v, want b", got)
	}
	if got := findTLSConfiguration(list, "a"); got != a {
		t.Errorf("find a = %v, want a", got)
	}
	if got := findTLSConfiguration(list, "missing"); got != nil {
		t.Errorf("find missing = %v, want nil", got)
	}
	if got := findTLSConfiguration(nil, "a"); got != nil {
		t.Errorf("find in empty list = %v, want nil", got)
	}
}

func assertStrings(t *testing.T, name string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s = %v, want %v", name, got, want)
		return
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s = %v, want %v", name, got, want)
			return
		}
	}
}

// TestTLSDomainNames extracts hostnames from TLS domain relations. Synthetic:
// no target showed this; the nil-element case guards convert-style panics on a
// relation the API left sparse.
func TestTLSDomainNames(t *testing.T) {
	tests := []struct {
		name    string
		domains []*fastly.TLSDomain
		want    []string
	}{
		{
			name:    "nil list",
			domains: nil,
			want:    []string{},
		},
		{
			name:    "names, with a nil element skipped",
			domains: []*fastly.TLSDomain{{ID: "www.example.com"}, nil, {ID: "api.example.com"}},
			want:    []string{"www.example.com", "api.example.com"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tlsDomainNames(tc.domains)
			if len(got) != len(tc.want) {
				t.Fatalf("len = %d (%v), want %d (%v)", len(got), got, len(tc.want), tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Errorf("[%d] = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}
