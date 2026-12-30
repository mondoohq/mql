// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// measuredRouting merges the measured dynamic files in the order Traefik's
// file provider reads the directory: sorted, subdirectories in place.
func measuredRouting(t *testing.T) Merged {
	t.Helper()
	var parts []NamedRouting
	for _, f := range []string{"dynamic/routers.yml", "dynamic/sub/middlewares.toml", "dynamic/tls.yml"} {
		parts = append(parts, NamedRouting{Source: f, Routing: NewRouting(readMeasured(t, f))})
	}
	return Merge(parts)
}

func names[T any](items []T, name func(T) string) []string {
	out := make([]string, 0, len(items))
	for _, i := range items {
		out = append(out, name(i))
	}
	return out
}

// Measured: traefik:v3 (3.8.2), 2026-12-16, testdata/measured/dynamic.
// /api/rawdata listed the routers dashboard, plain and shopRouter, the TCP
// router pg and the UDP router dnsRouter, with the services and middlewares
// checked below.
func TestNewRoutingMeasured(t *testing.T) {
	m := measuredRouting(t)

	assert.Equal(t, []string{"dashboard", "plain", "shopRouter", "pg", "dnsRouter"},
		names(m.Routers, func(r RouterConfig) string { return r.Name }))

	byName := map[string]RouterConfig{}
	for _, r := range m.Routers {
		byName[r.Name] = r
	}
	shop := byName["shopRouter"]
	assert.Equal(t, "http", shop.Protocol)
	assert.Equal(t, "Host(`shop.example.com`)", shop.Rule)
	assert.Equal(t, "shop", shop.Service)
	assert.Equal(t, []string{"auth", "allowlist"}, shop.Middlewares)
	assert.Empty(t, shop.EntryPoints, "attached to the default entry points")
	assert.True(t, shop.TLS, "a tls block turns TLS on")
	assert.Equal(t, "legacy", shop.TLSOptions)

	assert.Equal(t, "api@internal", byName["dashboard"].Service)
	assert.Equal(t, "le", byName["dashboard"].TLSCertResolver)
	assert.Equal(t, []string{"webSecure"}, byName["dashboard"].EntryPoints)
	assert.Equal(t, int64(10), byName["plain"].Priority)
	assert.False(t, byName["plain"].TLS)

	pg := byName["pg"]
	assert.Equal(t, "tcp", pg.Protocol)
	assert.True(t, pg.TLS)
	assert.True(t, pg.TLSPassthrough)
	assert.Equal(t, "udp", byName["dnsRouter"].Protocol)

	svc := map[string]ServiceConfig{}
	for _, s := range m.Services {
		svc[s.Protocol+"/"+s.Name] = s
	}
	shopSvc := svc["http/shop"]
	assert.Equal(t, "loadBalancer", shopSvc.Type)
	assert.Equal(t, []string{"https://10.0.0.5:8443", "http://10.0.0.6:8080"}, shopSvc.Servers)
	require.NotNil(t, shopSvc.PassHostHeader)
	assert.False(t, *shopSvc.PassHostHeader)
	assert.True(t, shopSvc.HealthCheck)
	assert.Equal(t, "/health", shopSvc.HealthCheckPath)
	assert.True(t, shopSvc.StickyCookie)
	assert.True(t, shopSvc.CookieSecure)
	assert.True(t, shopSvc.CookieHTTPOnly)
	assert.Equal(t, "strict", shopSvc.CookieSameSite)
	assert.Equal(t, "insecureTransport", shopSvc.ServersTransport)

	weighted := svc["http/weighted"]
	assert.Equal(t, "weighted", weighted.Type)
	assert.Equal(t, []string{"shop", "legacy@docker"}, weighted.Services)
	assert.Empty(t, weighted.Servers)
	assert.Equal(t, []string{"10.0.0.7:5432"}, svc["tcp/pg"].Servers)
	assert.Equal(t, []string{"10.0.0.8:53"}, svc["udp/dnsService"].Servers)

	require.Len(t, m.ServersTransports, 1)
	assert.Equal(t, ServersTransportConfig{
		Name: "insecureTransport", Protocol: "http", ServerName: "shop.internal",
		InsecureSkipVerify: true, RootCAs: []string{"/etc/traefik/certs/ca.pem"},
	}, m.ServersTransports[0])
}

// Measured: traefik:v3 (3.8.2), 2026-12-16. Traefik logged "HTTP middleware
// already configured, skipping" for dup in tls.yml, and /api/rawdata showed
// dup@file as the redirectScheme from sub/middlewares.toml.
func TestMergeFirstDeclarationWins(t *testing.T) {
	m := measuredRouting(t)

	mws := map[string]MiddlewareConfig{}
	for _, mw := range m.Middlewares {
		mws[mw.Name] = mw
	}
	assert.Len(t, mws, 4)
	assert.Equal(t, "redirectScheme", mws["dup"].Type)
	assert.Equal(t, map[string]any{"scheme": "https"}, mws["dup"].Settings)
	assert.Equal(t, "dynamic/sub/middlewares.toml", m.Sources[SourceKey("middleware", "http", "dup")])
	assert.Equal(t, []string{
		"dynamic/tls.yml: middleware dup is skipped because dynamic/sub/middlewares.toml declares it first",
	}, m.Duplicates)
	assert.Equal(t, "dynamic/routers.yml", m.Sources[SourceKey("router", "tcp", "pg")])
}

// Measured: traefik:v3 (3.8.2), 2026-12-16, sub/middlewares.toml with its
// htpasswd hashes replaced by hashes of a placeholder password.
func TestMiddlewareSettingsMeasured(t *testing.T) {
	m := measuredRouting(t)
	mws := map[string]MiddlewareConfig{}
	for _, mw := range m.Middlewares {
		mws[mw.Name] = mw
	}

	auth := mws["auth"]
	assert.Equal(t, "basicAuth", auth.Type)
	assert.Equal(t, map[string]any{"users": []any{"admin:$apr1$" + Redacted, "ops:{SHA}" + Redacted}}, auth.Settings)

	assert.Equal(t, "ipAllowList", mws["allowlist"].Type)
	assert.Equal(t, map[string]any{"sourceRange": []any{"10.0.0.0/8", "192.168.0.0/16"}}, mws["allowlist"].Settings)

	headers := mws["secure-headers"]
	assert.Equal(t, "headers", headers.Type)
	assert.Equal(t, map[string]any{
		"stsSeconds": int64(31536000), "stsIncludeSubdomains": true, "frameDeny": true,
		"contentTypeNosniff": true, "customRequestHeaders": map[string]any{"X-Forwarded-Proto": "https"},
	}, headers.Settings)
}

// Measured: traefik:v3 (3.8.2), 2026-12-16, dynamic/tls.yml. The log named
// the TLS options legacy@file, modern@file and the implicit default.
func TestTLSMeasured(t *testing.T) {
	m := measuredRouting(t)

	opts := WithDefaultTLSOption(m.TLSOptions)
	assert.Equal(t, []string{"legacy", "modern", "default"}, names(opts, func(o TLSOptionConfig) string { return o.Name }))
	legacy, modern, def := opts[0], opts[1], opts[2]
	assert.Equal(t, "VersionTLS10", legacy.MinVersion)
	assert.Equal(t, []string{"TLS_RSA_WITH_AES_128_CBC_SHA"}, legacy.CipherSuites)
	assert.Equal(t, "VerifyClientCertIfGiven", legacy.ClientAuthType)
	assert.Equal(t, []string{"/etc/traefik/certs/ca.pem"}, legacy.ClientAuthCAFiles)
	assert.False(t, legacy.SNIStrict)
	assert.Equal(t, "VersionTLS13", modern.MinVersion)
	assert.True(t, modern.SNIStrict)
	assert.Equal(t, DefaultClientAuthType, modern.ClientAuthType)
	assert.True(t, def.Implicit)
	assert.Equal(t, DefaultTLSMinVersion, def.MinVersion)
	assert.False(t, legacy.Implicit)

	require.Len(t, m.TLSCertificates, 1)
	assert.Equal(t, TLSCertificateConfig{
		Source: "dynamic/tls.yml", CertFile: "/etc/traefik/certs/shop.pem",
		KeyFile: "/etc/traefik/certs/shop.key", Stores: []string{"default"},
	}, m.TLSCertificates[0])
	require.Len(t, m.TLSStores, 1)
	assert.Equal(t, "default", m.TLSStores[0].Name)
	assert.Equal(t, "/etc/traefik/certs/shop.pem", m.TLSStores[0].DefaultCertFile)
}

// Synthetic: no target showed this. A declared `default` option replaces the
// implicit one rather than adding a second.
func TestWithDefaultTLSOptionDeclared(t *testing.T) {
	opts := WithDefaultTLSOption([]TLSOptionConfig{{Name: "default", MinVersion: "VersionTLS13"}})
	require.Len(t, opts, 1)
	assert.False(t, opts[0].Implicit)
	assert.Equal(t, "VersionTLS13", opts[0].MinVersion)
}

// Synthetic: no target showed these. Certificates are kept from every file,
// each with its own source, while names repeat across protocols freely.
func TestMergeSynthetic(t *testing.T) {
	m := Merge([]NamedRouting{
		{Source: "a.yml", Routing: Routing{
			Routers:         []RouterConfig{{Name: "x", Protocol: "http"}},
			TLSCertificates: []TLSCertificateConfig{{CertFile: "a.pem"}},
		}},
		{Source: "b.yml", Routing: Routing{
			Routers:         []RouterConfig{{Name: "x", Protocol: "tcp"}, {Name: "x", Protocol: "http", Rule: "later"}},
			TLSCertificates: []TLSCertificateConfig{{CertFile: "b.pem"}},
		}},
	})
	require.Len(t, m.Routers, 2)
	assert.Empty(t, m.Routers[0].Rule)
	assert.Equal(t, "tcp", m.Routers[1].Protocol)
	assert.Len(t, m.Duplicates, 1)
	assert.Equal(t, []string{"a.yml", "b.yml"}, names(m.TLSCertificates, func(c TLSCertificateConfig) string { return c.Source }))
}

// Synthetic: reference forms from Traefik's documentation.
func TestSplitRef(t *testing.T) {
	for _, tc := range []struct{ ref, provider, name, from string }{
		{"auth", "file", "auth", "file"},
		{"auth@docker", "file", "auth", "docker"},
		{"api@internal", "file", "api", "internal"},
		{"@file", "docker", "@file", "docker"},
	} {
		name, from := SplitRef(tc.ref, tc.provider)
		assert.Equal(t, tc.name, name, tc.ref)
		assert.Equal(t, tc.from, from, tc.ref)
	}
}

// Synthetic, from Traefik's middleware builder: names in a chain belong to the
// chain's provider, and a chain that contains itself is an error there.
func TestExpandChains(t *testing.T) {
	r := NewRouting(Keys{
		"http.middlewares.outer.chain.middlewares[0]": "hdr",
		"http.middlewares.outer.chain.middlewares[1]": "inner@docker",
		"http.middlewares.loop.chain.middlewares":     "hdr, loop",
		"http.middlewares.hdr.headers.framedeny":      "true",
	}, nil)
	chains := map[MiddlewareRef][]string{{"inner", "docker"}: {"auth"}}
	for _, mw := range r.Middlewares {
		if mw.Type == "chain" {
			chains[MiddlewareRef{mw.Name, "file"}] = mw.Chain
		}
	}
	expand := func(refs ...string) []MiddlewareRef {
		return ExpandChains(refs, "file", func(ref MiddlewareRef) ([]string, bool) { c, ok := chains[ref]; return c, ok })
	}
	assert.Equal(t, []MiddlewareRef{{"hdr", "file"}, {"auth", "docker"}, {"last", "file"}}, expand("outer", "last", "hdr"))
	assert.Equal(t, []MiddlewareRef{{"hdr", "file"}}, expand("loop"))
}

// Measured: traefik 3.8.2 (darwin/arm64), 2026-12-26. A router on two entry
// points, one with basicAuth, answered 401 on that one and served the other.
func TestEffectiveMiddlewares(t *testing.T) {
	auth, hdr, own := MiddlewareRef{"auth", "file"}, MiddlewareRef{"hdr", "file"}, MiddlewareRef{"own", "file"}
	list := func(refs ...MiddlewareRef) []MiddlewareRef { return refs }

	assert.Equal(t, list(auth, own), EffectiveMiddlewares([][]MiddlewareRef{{auth}}, list(own, auth)))
	assert.Equal(t, list(own), EffectiveMiddlewares([][]MiddlewareRef{{auth}, {}}, list(own)))
	assert.Equal(t, list(hdr, own), EffectiveMiddlewares([][]MiddlewareRef{{auth, hdr}, {hdr}}, list(own)))
	assert.Equal(t, list(own), EffectiveMiddlewares(nil, list(own)))
}
