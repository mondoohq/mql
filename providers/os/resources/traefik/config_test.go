// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The files in testdata are the configuration of the measured Traefik host:
// traefik:v3 (3.8.0) started with --configFile=/opt/traefik/static.yml, the
// file provider reading /opt/traefik/dynamic, where routers.yml sits at the
// top and tls.toml in sub/. acme-without-keys.json is its ACME storage with
// the account and the certificate's private key removed.
func readTestdata(t *testing.T, name string) Keys {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	tree, err := ParseFile(name, data)
	require.NoError(t, err)
	return Flatten(tree)
}

// Measured: traefik:v3 (3.8.0), 2026-12-03, testdata/static.yml. Keys are
// lowercased whatever the file's case, values keep theirs, an empty section
// (`tls: {}`) is a key with an empty value, and a YAML list carries indexes.
// Fails if either loader or the flattening changes one of these.
func TestParseFileFlatten(t *testing.T) {
	static := readTestdata(t, "static.yml")
	assert.Equal(t, ":80", static["entrypoints.web.address"])
	assert.Equal(t, "websecure", static["entrypoints.web.http.redirections.entrypoint.to"])
	v, ok := static["entrypoints.websecure.http.tls"]
	assert.True(t, ok)
	assert.Equal(t, "", v)
	assert.Equal(t, "true", static["api.insecure"])
	assert.Equal(t, "/opt/traefik/dynamic", static["providers.file.directory"])
	assert.Equal(t, "admin@example.com", static["certificatesresolvers.le.acme.email"])

	routers := readTestdata(t, "routers.yml")
	assert.Equal(t, "websecure", routers["http.routers.shop.entrypoints[0]"])
	assert.Equal(t, "Host(`shop.example.com`) || Host(`www.shop.example.com`)", routers["http.routers.shop.rule"])
	assert.Equal(t, "HostRegexp(`^[a-z]+\\.apps\\.example\\.com$`)", routers["http.routers.apps.rule"])
	assert.Equal(t, "http://127.0.0.1:9001", routers["http.services.shop.loadbalancer.servers[0].url"])

	tls := readTestdata(t, "tls.toml")
	assert.Equal(t, "/opt/traefik/certs/shop.pem", tls["tls.certificates[0].certfile"])
	assert.Equal(t, "/opt/traefik/certs/wild-apps.pem", tls["tls.certificates[1].certfile"])
	assert.Equal(t, "/opt/traefik/certs/default.pem", tls["tls.stores.default.defaultcertificate.certfile"])
}

// Synthetic: no target showed these. The extension picks the loader, and a
// file that does not parse is an error rather than an empty configuration.
func TestParseFileErrors(t *testing.T) {
	_, err := ParseFile("traefik.toml", []byte("entryPoints:\n  web:\n    address: \":80\"\n"))
	assert.Error(t, err)
	_, err = ParseFile("traefik.yml", []byte("entryPoints: [unclosed\n"))
	assert.Error(t, err)

	tree, err := ParseFile("TRAEFIK.TOML", []byte("[entryPoints.web]\naddress = \":80\"\n"))
	require.NoError(t, err)
	assert.Equal(t, Keys{"entrypoints.web.address": ":80"}, Flatten(tree))

	tree, err = ParseFile("traefik.yml", []byte("api:\nproviders:\n  docker: {}\n  file:\n    watch: []\n"))
	require.NoError(t, err)
	assert.Equal(t, Keys{"api": "", "providers.docker": "", "providers.file.watch": ""}, Flatten(tree))
}

// Measured: the command lines of the two measured Traefik 3.8.0 containers,
// 2026-12-03, read from /proc/1/cmdline. Synthetic: a flag with its value in
// the next argument, a flag alone, a single dash, and an argument that is not
// a flag.
func TestFlagKeys(t *testing.T) {
	assert.Equal(t, Keys{"configfile": "/opt/traefik/static.yml"}, FlagKeys([]string{"--configFile=/opt/traefik/static.yml"}))
	assert.Equal(t, "/opt/traefik/static.yml", ConfigFileFlag([]string{"--configFile=/opt/traefik/static.yml"}))

	assert.Equal(t, Keys{
		"providers.docker":                  "true",
		"providers.docker.exposedbydefault": "false",
		"providers.docker.network":          "tknet",
		"entrypoints.web.address":           ":80",
		"entrypoints.websecure.address":     ":443",
		"entrypoints.websecure.http.tls":    "true",
		"api.insecure":                      "true",
	}, FlagKeys([]string{
		"--providers.docker=true",
		"--providers.docker.exposedByDefault=false",
		"--providers.docker.network=tknet",
		"--entryPoints.web.address=:80",
		"--entryPoints.websecure.address=:443",
		"--entryPoints.websecure.http.tls=true",
		"--api.insecure=true",
	}))

	assert.Equal(t, Keys{
		"configfile":   "/etc/Traefik.yml",
		"api.insecure": "true",
		"log.level":    "DEBUG",
	}, FlagKeys([]string{"--configFile", "/etc/Traefik.yml", "--api.insecure", "-log.level=DEBUG", "stray"}))
	assert.Equal(t, "", ConfigFileFlag([]string{"--api.insecure"}))
	assert.Equal(t, Keys{}, FlagKeys(nil))
}

// Synthetic: no target showed these. Only TRAEFIK_ variables count, in any
// case, and each `_` is a level.
func TestEnvKeys(t *testing.T) {
	assert.Equal(t, Keys{
		"entrypoints.web.address":       ":8000",
		"providers.docker":              "true",
		"entrypoints.websecure.address": ":8443",
	}, EnvKeys(map[string]string{
		"TRAEFIK_ENTRYPOINTS_WEB_ADDRESS":       ":8000",
		"TRAEFIK_PROVIDERS_DOCKER":              "true",
		"traefik_entrypoints_websecure_address": ":8443",
		"TRAEFIK_":                              "x",
		"PATH":                                  "/usr/bin",
		"MY_TRAEFIK_API":                        "true",
	}))
}

// Synthetic: no target showed these.
func TestKeys(t *testing.T) {
	k := Keys{
		"providers.docker":                        "",
		"providers.file.directory":                "/etc/traefik/dynamic",
		"api.dashboard":                           "false",
		"api.debug":                               "yes",
		"entrypoints.web.address":                 ":80",
		"entrypoints.websecure.address":           ":443",
		"entrypoints.websecure.http.tls":          "",
		"http.routers.a.entrypoints":              "web, websecure,",
		"http.routers.b.entrypoints[0]":           "web",
		"http.routers.b.entrypoints[1]":           "websecure",
		"tls.certificates[0].certfile":            "/a.pem",
		"metrics.prometheus":                      "false",
		"metrics.prometheus.addentrypointslabels": "true",
		"entrypointsextra.ignored":                "x",
		"http.routers.c.tls.domains[0].main":      "c.example.com",
		"http.routers.c.tls.domains[0].sans[0]":   "www.c.example.com",
		"http.routers.c.tls.domains[0].sans[1]":   "api.c.example.com",
	}

	assert.True(t, k.Has("providers"))
	assert.True(t, k.Has("providers.docker"))
	assert.True(t, k.Has("tls.certificates"))
	assert.False(t, k.Has("providers.dock"))
	assert.False(t, k.Has("tls.certificates[1]"))

	assert.True(t, k.Enabled("providers.docker"))
	assert.True(t, k.Enabled("entrypoints.websecure.http.tls"))
	assert.False(t, k.Enabled("entrypoints.web.http.tls"))
	assert.False(t, k.Enabled("metrics.prometheus"))

	assert.False(t, k.Bool("api.dashboard", true))
	assert.True(t, k.Bool("api.debug", true))
	assert.False(t, k.Bool("api.debug", false))
	assert.True(t, k.Bool("api.missing", true))

	assert.Equal(t, []string{"web", "websecure"}, k.Names("entrypoints"))
	assert.Equal(t, []string{"a", "b", "c"}, k.Names("http.routers"))
	assert.Nil(t, k.Names("http.middlewares"))

	assert.Equal(t, []string{"web", "websecure"}, k.List("http.routers.a.entrypoints"))
	assert.Equal(t, []string{"web", "websecure"}, k.List("http.routers.b.entrypoints"))
	assert.Equal(t, []string{"www.c.example.com", "api.c.example.com"}, k.List("http.routers.c.tls.domains[0].sans"))
	assert.Nil(t, k.List("http.routers.c.entrypoints"))
}
