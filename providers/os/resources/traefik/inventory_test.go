// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readMeasured reads a file of testdata/measured, the configuration of a
// traefik:v3 (3.8.2) container started with
// --configFile=/etc/traefik/traefik.yml on 2026-12-16, the file provider
// reading /etc/traefik/dynamic. Traefik loaded it; the expected values below
// are what Traefik's own API (/api/rawdata, /api/entrypoints) reported.
func readMeasured(t *testing.T, name string) (Keys, NameCase) {
	t.Helper()
	data, err := os.ReadFile("testdata/measured/" + name)
	require.NoError(t, err)
	tree, err := ParseFile(name, data)
	require.NoError(t, err)
	return Flatten(tree), NameCaseOf(tree)
}

func entryPointByName(t *testing.T, inv Inventory, name string) EntryPointConfig {
	t.Helper()
	for _, ep := range inv.EntryPoints {
		if ep.Name == name {
			return ep
		}
	}
	require.Failf(t, "entry point not found", "%s", name)
	return EntryPointConfig{}
}

// Measured: traefik:v3 (3.8.2), 2026-12-16, testdata/measured/traefik.yml.
// Traefik's /api/entrypoints listed dns :5353/udp, internal 127.0.0.1:8081,
// postgres :5432, traefik :8080, web :80 and webSecure :443: the names keep
// their case, and api.insecure adds `traefik`.
func TestNewInventoryEntryPoints(t *testing.T) {
	inv := NewInventory(readMeasured(t, "traefik.yml"))

	var names []string
	for _, ep := range inv.EntryPoints {
		names = append(names, ep.Name)
	}
	assert.Equal(t, []string{"dns", "internal", "postgres", "traefik", "web", "webSecure"}, names)

	internal := entryPointByName(t, inv, "traefik")
	assert.True(t, internal.Implicit)
	assert.Equal(t, int64(8080), internal.Port)

	dns := entryPointByName(t, inv, "dns")
	assert.Equal(t, "udp", dns.Protocol)
	assert.Equal(t, int64(5353), dns.Port)

	local := entryPointByName(t, inv, "internal")
	assert.Equal(t, "127.0.0.1", local.Host)
	assert.True(t, local.ProxyProtocol)
	assert.False(t, local.ProxyProtocolInsecure)
	assert.Equal(t, []string{"10.0.0.0/8"}, local.ProxyProtocolTrustedIPs)

	web := entryPointByName(t, inv, "web")
	assert.Equal(t, "webSecure", web.RedirectTo)
	assert.Equal(t, "https", web.RedirectScheme, "Traefik's default scheme")
	assert.True(t, web.RedirectPermanent, "Traefik's default")
	assert.False(t, web.TLS)
	assert.Equal(t, int64(DefaultReadTimeout), web.ReadTimeout)
	assert.Equal(t, int64(DefaultIdleTimeout), web.IdleTimeout)

	secure := entryPointByName(t, inv, "webSecure")
	assert.True(t, secure.AsDefault)
	assert.True(t, secure.ForwardedHeadersInsecure)
	assert.True(t, secure.TLS)
	assert.Equal(t, "le", secure.TLSCertResolver)
	assert.Equal(t, "modern", secure.TLSOptions)
	assert.Equal(t, []string{"example.com", "*.example.com"}, secure.TLSDomains)
	assert.Equal(t, []string{"secure-headers@file"}, secure.Middlewares)
	assert.Equal(t, int64(0), secure.ReadTimeout, "readTimeout: 0 turns the limit off")
	assert.Equal(t, int64(300), secure.IdleTimeout, "idleTimeout: 5m")
	assert.True(t, secure.HTTP3)
	assert.True(t, secure.SanitizePath)

	// The default entry points of routers that name none: Traefik attached
	// shopRouter, which names none, to webSecure, the one marked asDefault.
	assert.Equal(t, []string{"webSecure"}, inv.DefaultEntryPointsFor("http"))
	assert.Equal(t, []string{"dns"}, inv.DefaultEntryPointsFor("udp"))
}

// Measured: traefik:v3 (3.8.2), 2026-12-16, testdata/measured/traefik.yml.
func TestNewInventorySettings(t *testing.T) {
	inv := NewInventory(readMeasured(t, "traefik.yml"))

	assert.True(t, inv.APIEnabled)
	assert.True(t, inv.APIInsecure)
	assert.True(t, inv.APIDashboard, "the dashboard is on unless turned off")
	assert.True(t, inv.APIDebug)
	assert.True(t, inv.PingEnabled)
	assert.Equal(t, "DEBUG", inv.LogLevel)
	assert.Equal(t, "json", inv.LogFormat)
	assert.True(t, inv.AccessLogEnabled)
	assert.Equal(t, "/var/log/traefik/access.log", inv.AccessLogFilePath)
	assert.Equal(t, "common", inv.AccessLogFormat)
	assert.Equal(t, "keep", inv.AccessLogHeadersMode)
	assert.Equal(t, []string{"prometheus"}, inv.MetricsExporters)
	assert.False(t, inv.TracingEnabled)
	assert.False(t, inv.CheckNewVersion)
	assert.False(t, inv.SendAnonymousUsage)
	assert.True(t, inv.ServersTransportInsecureSkipVerify)

	require.Len(t, inv.Providers, 2)
	docker, file := inv.Providers[0], inv.Providers[1]
	assert.Equal(t, "docker", docker.Name)
	require.NotNil(t, docker.ExposedByDefault)
	assert.False(t, *docker.ExposedByDefault)
	assert.Equal(t, []string{DefaultDockerEndpoint}, docker.Endpoints)
	require.NotNil(t, docker.Watch)
	assert.True(t, *docker.Watch)
	assert.Nil(t, docker.AllowCrossNamespace, "not a Kubernetes provider")
	assert.Equal(t, map[string]any{"exposedByDefault": false, "network": "proxy"}, docker.Settings)
	assert.Equal(t, "file", file.Name)
	assert.Equal(t, "/etc/traefik/dynamic", file.Directory)
	require.NotNil(t, file.Watch)
	assert.False(t, *file.Watch)
	assert.Nil(t, file.ExposedByDefault)

	require.Len(t, inv.CertificateResolvers, 2)
	dns, le := inv.CertificateResolvers[0], inv.CertificateResolvers[1]
	assert.Equal(t, CertificateResolver{
		Name: "dnsle", Type: "acme", Email: "ops@example.com",
		CAServer: DefaultACMECAServer, Storage: DefaultACMEStorage, KeyType: DefaultACMEKeyType,
		Challenge: "dns", DNSProvider: "cloudflare", CertificatesDuration: DefaultACMEDuration,
	}, dns)
	assert.Equal(t, "https://acme-staging-v02.api.letsencrypt.org/directory", le.CAServer)
	assert.Equal(t, "/etc/traefik/acme.json", le.Storage)
	assert.Equal(t, "http", le.Challenge)
	assert.Equal(t, "web", le.ChallengeEntryPoint)

	assert.Equal(t, []Plugin{{Name: "demo", ModuleName: "github.com/traefik/plugindemo", Local: true}}, inv.Plugins)
}

// Measured: traefik:v3 (3.8.2), 2026-12-16, started with the flags below
// and no configuration file. Traefik's API listed web :80 and websecure
// :443 and no `traefik` entry point, since the API is not insecure.
func TestNewInventoryFlags(t *testing.T) {
	args := []string{
		"--entrypoints.web.address=:80", "--entrypoints.websecure.address=:443",
		"--entrypoints.websecure.http.tls=true", "--providers.docker",
		"--providers.docker.exposedbydefault=false", "--api.dashboard=true", "--log.level=INFO",
	}
	inv := NewInventory(FlagKeys(args), NameCaseOfDotted(FlagNames(args)))
	require.Len(t, inv.EntryPoints, 2)
	assert.Equal(t, "web", inv.EntryPoints[0].Name)
	assert.Equal(t, "websecure", inv.EntryPoints[1].Name)
	assert.True(t, inv.EntryPoints[1].TLS)
	assert.True(t, inv.APIEnabled)
	assert.False(t, inv.APIInsecure)
	assert.Equal(t, "INFO", inv.LogLevel)
	require.Len(t, inv.Providers, 1)
	assert.False(t, *inv.Providers[0].ExposedByDefault)
	assert.Equal(t, map[string]any{"exposedbydefault": false}, inv.Providers[0].Settings, "flags give option names in lowercase")
}

// Measured: traefik:v3 (3.8.2) and traefik:v2.11 (2.11.66), 2026-12-16.
// With only TRAEFIK_ENTRYPOINTS_WEB_ADDRESS=:8000 and TRAEFIK_API_INSECURE,
// Traefik's API listed traefik :8080 and web :8000. With only --api.insecure
// and no entry point, it listed http :80 and traefik :8080.
func TestNewInventoryImplicitEntryPoints(t *testing.T) {
	env := EnvKeys(map[string]string{
		"TRAEFIK_ENTRYPOINTS_WEB_ADDRESS": ":8000",
		"TRAEFIK_API_INSECURE":            "true",
		"PATH":                            "/usr/bin",
	})
	inv := NewInventory(env, nil)
	require.Len(t, inv.EntryPoints, 2)
	assert.Equal(t, "traefik", inv.EntryPoints[0].Name)
	assert.True(t, inv.EntryPoints[0].Implicit)
	assert.Equal(t, "web", inv.EntryPoints[1].Name)
	assert.Equal(t, int64(8000), inv.EntryPoints[1].Port)

	inv = NewInventory(FlagKeys([]string{"--api.insecure"}), nil)
	require.Len(t, inv.EntryPoints, 2)
	assert.Equal(t, EntryPointConfig{
		Name: "http", Address: ":80", Port: 80, Protocol: "tcp", Implicit: true,
		ReadTimeout: DefaultReadTimeout, WriteTimeout: DefaultWriteTimeout, IdleTimeout: DefaultIdleTimeout,
		SanitizePath: true,
	}, inv.EntryPoints[0])
	assert.Equal(t, "traefik", inv.EntryPoints[1].Name)
}

// Synthetic: no target showed these. Traefik adds the `traefik` entry point
// for ping and Prometheus only when they are routed to it automatically, and
// keeps a configured one; a configured `traefik` without an address listens
// on :8080.
func TestNewInventoryInternalEntryPointRules(t *testing.T) {
	for _, tc := range []struct {
		desc string
		keys Keys
		want bool
	}{
		{"ping on its own", Keys{"ping": ""}, true},
		{"ping on another entry point", Keys{"ping.entrypoint": "web", "entrypoints.web.address": ":80"}, false},
		{"ping routed manually", Keys{"ping.manualrouting": "true"}, false},
		{"prometheus", Keys{"metrics.prometheus": ""}, true},
		{"insecure rest provider", Keys{"providers.rest.insecure": "true"}, true},
		{"secure api", Keys{"api.dashboard": "true"}, false},
		{"api turned off", Keys{"api": "false", "api.insecure": "true"}, false},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			assert.Equal(t, tc.want, internalEntryPointNeeded(tc.keys))
		})
	}

	inv := NewInventory(Keys{"entrypoints.traefik.http.middlewares": "auth@file"}, nil)
	require.Len(t, inv.EntryPoints, 1)
	assert.Equal(t, ":8080", inv.EntryPoints[0].Address)
	assert.False(t, inv.EntryPoints[0].Implicit)
}

// Synthetic: no target showed these. Without a configuration Traefik logs
// at ERROR, checks for new versions, and sends no usage statistics; Docker
// routes every container unless told otherwise, and the Kubernetes CRD
// provider keeps references within a namespace.
func TestNewInventoryDefaults(t *testing.T) {
	inv := NewInventory(Keys{"providers.docker": "", "providers.kubernetescrd": ""}, nil)
	assert.Equal(t, DefaultLogLevel, inv.LogLevel)
	assert.True(t, inv.CheckNewVersion)
	assert.False(t, inv.SendAnonymousUsage)
	assert.False(t, inv.APIEnabled)
	assert.False(t, inv.APIDashboard, "no dashboard without the API")
	assert.False(t, inv.AccessLogEnabled)
	assert.Empty(t, inv.AccessLogHeadersMode)
	require.Len(t, inv.Providers, 2)
	assert.True(t, *inv.Providers[0].ExposedByDefault)
	assert.False(t, *inv.Providers[1].AllowCrossNamespace)
	assert.False(t, *inv.Providers[1].AllowExternalNameServices)
	assert.Nil(t, inv.Providers[1].ExposedByDefault)
}

// Synthetic: no target showed these address shapes.
func TestSplitAddress(t *testing.T) {
	for _, tc := range []struct {
		in, host, proto string
		port            int64
	}{
		{":443", "", "tcp", 443},
		{"10.0.0.1:80/tcp", "10.0.0.1", "tcp", 80},
		{"[::1]:8443", "::1", "tcp", 8443},
		{":53/UDP", "", "udp", 53},
		{"", "", "tcp", 0},
		{":notaport", "", "tcp", 0},
	} {
		host, port, proto := splitAddress(tc.in)
		assert.Equal(t, tc.host, host, tc.in)
		assert.Equal(t, tc.port, port, tc.in)
		assert.Equal(t, tc.proto, proto, tc.in)
	}
}

// Measured: traefik 3.8.2 (darwin/arm64), 2026-12-26, a request with the
// headers Authorization, Cookie and X-Other for each configuration.
func TestAccessLogHeaders(t *testing.T) {
	const p = "accesslog.fields.headers."
	for name, tc := range map[string]struct {
		keys  Keys
		mode  string
		names map[string]string
	}{
		"kept and redacted despite the default": {
			Keys{p + "defaultmode": "drop", p + "names.authorization": "keep", p + "names.cookie": "redact"},
			"drop", map[string]string{"Authorization": "keep", "Cookie": "redact"},
		},
		"dropped despite the default": {
			Keys{p + "defaultmode": "keep", p + "names.authorization": "drop", p + "names.cookie": "drop"},
			"keep", map[string]string{"Authorization": "drop", "Cookie": "drop"},
		},
		// Traefik logged Cookie and X-Other in clear.
		"unknown modes": {
			Keys{p + "defaultmode": "Drop", p + "names.authorization": "drop", p + "names.cookie": "Redact"},
			"keep", map[string]string{"Authorization": "drop", "Cookie": "keep"},
		},
		"no default mode": {
			Keys{p + "names.authorization": "keep"},
			"drop", map[string]string{"Authorization": "keep"},
		},
	} {
		inv := NewInventory(tc.keys, nil)
		assert.Equal(t, tc.mode, inv.AccessLogHeadersMode, name)
		assert.Equal(t, tc.names, inv.AccessLogHeaders, name)
	}
}

// Synthetic: no cluster was available. The options are those of the provider
// structs in Traefik 3.8.2.
func TestKubernetesProviderNamespaceOptions(t *testing.T) {
	provider := func(name string, k Keys) Provider {
		k["providers."+name] = ""
		inv := NewInventory(k, nil)
		require.Len(t, inv.Providers, 1)
		return inv.Providers[0]
	}
	gw := provider("kubernetesgateway", Keys{})
	assert.Nil(t, gw.AllowCrossNamespace)
	assert.Nil(t, gw.AllowExternalNameServices)

	nginx := provider("kubernetesingressnginx", Keys{})
	assert.Nil(t, nginx.AllowCrossNamespace)
	assert.Equal(t, boolPtr(true), nginx.AllowExternalNameServices)

	nginx = provider("kubernetesingressnginx", Keys{
		"providers.kubernetesingressnginx.allowcrossnamespaceresources": "true",
		"providers.kubernetesingressnginx.disablesvcexternalname":       "true",
	})
	assert.Equal(t, boolPtr(true), nginx.AllowCrossNamespace)
	assert.Equal(t, boolPtr(false), nginx.AllowExternalNameServices)
}
