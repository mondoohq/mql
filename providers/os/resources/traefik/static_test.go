// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Measured: traefik:v3 (3.8.0), 2026-12-03, testdata/static.yml. Traefik's
// /api/entrypoints listed internal (127.0.0.1:8081), syslog (:5514/udp),
// traefik (:8080), web (:80) and websecure (:443); the router without
// entryPoints (everywhere@file) was put on internal, web and websecure, not
// on traefik and not on the UDP one. Fails if the UDP entry point is kept,
// the traefik entry point is not added for api.insecure, the redirect or the
// TLS section is lost, or a router without entryPoints reaches traefik.
func TestNewStaticMeasured(t *testing.T) {
	s := NewStatic(readTestdata(t, "static.yml"))
	assert.Equal(t, []EntryPoint{
		{Name: "internal", Address: "127.0.0.1", Port: 8081},
		{Name: "traefik", Port: 8080},
		{Name: "web", Port: 80, RedirectTo: "websecure"},
		{Name: "websecure", Port: 443, TLS: true},
	}, s.EntryPoints)
	assert.Equal(t, []string{"internal", "web", "websecure"}, s.DefaultEntryPoints())
	assert.Equal(t, "/opt/traefik/dynamic", s.FileDirectory)
	assert.Equal(t, "", s.FileFilename)
	assert.Equal(t, map[string]string{"le": "/opt/traefik/acme.json"}, s.ACMEStorage)
	assert.True(t, s.APIInsecure)
	assert.True(t, s.APIDashboard)
	assert.False(t, s.Docker)
}

// Measured: traefik:v3 (3.8.0), 2026-12-03. Started with --api.insecure=true
// alone, /api/entrypoints listed http (:80) and traefik (:8080). The Docker
// container's flags are those of the measured Docker-provider host. Fails if
// the default entry point is not added, or the Docker settings are misread.
func TestNewStaticDefaults(t *testing.T) {
	s := NewStatic(FlagKeys([]string{"--api.insecure=true"}))
	assert.Equal(t, []EntryPoint{{Name: "http", Port: 80}, {Name: "traefik", Port: 8080}}, s.EntryPoints)
	assert.Equal(t, []string{"http"}, s.DefaultEntryPoints())

	s = NewStatic(FlagKeys([]string{
		"--providers.docker=true",
		"--providers.docker.exposedByDefault=false",
		"--providers.docker.network=tknet",
		"--entryPoints.web.address=:80",
		"--entryPoints.websecure.address=:443",
		"--entryPoints.websecure.http.tls=true",
		"--api.insecure=true",
	}))
	assert.True(t, s.Docker)
	assert.False(t, s.DockerExposedByDefault)
	assert.Equal(t, DefaultDockerRule, s.DockerDefaultRule)
	assert.Equal(t, []EntryPoint{
		{Name: "traefik", Port: 8080},
		{Name: "web", Port: 80},
		{Name: "websecure", Port: 443, TLS: true},
	}, s.EntryPoints)
}

// Synthetic, unless noted: no target showed these. Without api.insecure
// there is no traefik entry point, an entry point configured as traefik is
// not replaced, a resolver without storage keeps acme.json, the dashboard can
// be turned off, and entry points marked asDefault are the only ones a router
// without entryPoints listens on.
func TestNewStaticSynthetic(t *testing.T) {
	s := NewStatic(Keys{})
	assert.Equal(t, []EntryPoint{{Name: "http", Port: 80}}, s.EntryPoints)
	assert.False(t, s.APIInsecure)
	assert.True(t, s.DockerExposedByDefault)

	s = NewStatic(Keys{
		"api.insecure":                             "true",
		"entrypoints.traefik.address":              ":9000",
		"entrypoints.web.address":                  ":80",
		"entrypoints.web.asdefault":                "true",
		"entrypoints.alt.address":                  ":8000",
		"entrypoints.broken.address":               "nowhere",
		"entrypoints.web.http.tls.certresolver":    "le",
		"certificatesresolvers.le.acme.email":      "a@example.com",
		"certificatesresolvers.other.acme.storage": "/data/other.json",
		"providers.docker.defaultrule":             "Host(`{{ .Name }}.example.com`)",
		"providers.docker.exposedbydefault":        "false",
		"providers.file.filename":                  "dynamic.yml",
		"api.dashboard":                            "false",
	})
	assert.Equal(t, []EntryPoint{
		{Name: "alt", Port: 8000},
		{Name: "traefik", Port: 9000},
		{Name: "web", Port: 80, TLS: true, CertResolver: "le", AsDefault: true},
	}, s.EntryPoints)
	assert.Equal(t, []string{"web"}, s.DefaultEntryPoints())
	assert.Equal(t, map[string]string{"le": "acme.json", "other": "/data/other.json"}, s.ACMEStorage)
	assert.Equal(t, "Host(`{{ .Name }}.example.com`)", s.DockerDefaultRule)
	assert.Equal(t, "dynamic.yml", s.FileFilename)
	assert.False(t, s.APIDashboard)
	// Measured: traefik:v3 (3.8.0), 2026-12-03, started with
	// --providers.docker.exposedByDefault=false alone: /api/overview listed
	// the Docker provider. Any of its options turns it on.
	assert.True(t, s.Docker)

	s = NewStatic(Keys{"api.insecure": "true", "entrypoints.traefik.address": ":9000", "entrypoints.traefik.asdefault": "true"})
	assert.Empty(t, s.DefaultEntryPoints())
}

// Measured: `:80`, `127.0.0.1:8081` and `:5514/udp` from the measured
// static.yml. Synthetic: the other forms Traefik's entry point address takes.
func TestParseAddress(t *testing.T) {
	tests := []struct {
		in      string
		address string
		port    int64
		ok      bool
	}{
		{":80", "", 80, true},
		{"127.0.0.1:8081", "127.0.0.1", 8081, true},
		{":5514/udp", "", 0, false},
		{":443/tcp", "", 443, true},
		{":443/TCP", "", 443, true},
		{"[::1]:8443", "::1", 8443, true},
		{"[::]:80", "::", 80, true},
		{" 0.0.0.0:80 ", "0.0.0.0", 80, true},
		{"localhost", "", 0, false},
		{":http", "", 0, false},
		{":0", "", 0, false},
		{":70000", "", 0, false},
		{"", "", 0, false},
	}
	for _, tt := range tests {
		address, port, ok := ParseAddress(tt.in)
		assert.Equal(t, tt.ok, ok, tt.in)
		assert.Equal(t, tt.address, address, tt.in)
		assert.Equal(t, tt.port, port, tt.in)
	}
}
