// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: traefik:v3 (3.8.2) with --providers.docker
// --providers.docker.exposedbydefault=false, 2026-12-16, and two
// traefik/whoami containers. Traefik routed whoAmI@docker (rule
// Host(`who.example.com`), service who, middleware lim) and whoami2@docker
// (rule Host(`whoami2`), service whoami2).
func TestDockerRoutingMeasured(t *testing.T) {
	r, ok := DockerRouting(Container{Name: "whoami", Labels: map[string]string{
		"traefik.enable":                                     "true",
		"traefik.http.routers.whoAmI.rule":                   "Host(`who.example.com`)",
		"traefik.http.routers.whoAmI.entrypoints":            "websecure",
		"traefik.http.routers.whoAmI.middlewares":            "lim",
		"traefik.http.middlewares.lim.ratelimit.average":     "50",
		"traefik.http.services.who.loadbalancer.server.port": "80",
	}}, false, DefaultDockerRule)
	require.True(t, ok)
	require.Len(t, r.Routers, 1)
	assert.Equal(t, "whoAmI", r.Routers[0].Name)
	assert.Equal(t, "who", r.Routers[0].Service, "the router takes the only service")
	assert.Equal(t, []string{"websecure"}, r.Routers[0].EntryPoints)
	assert.Equal(t, []string{"lim"}, r.Routers[0].Middlewares)
	require.Len(t, r.Middlewares, 1)
	assert.Equal(t, MiddlewareConfig{Name: "lim", Protocol: "http", Type: "rateLimit", Settings: map[string]any{"average": int64(50)}}, r.Middlewares[0])

	r, ok = DockerRouting(Container{Name: "whoami2", Labels: map[string]string{"traefik.enable": "true"}}, false, DefaultDockerRule)
	require.True(t, ok)
	require.Len(t, r.Routers, 1)
	assert.Equal(t, RouterConfig{Name: "whoami2", Protocol: "http", Rule: "Host(`whoami2`)", Service: "whoami2"}, r.Routers[0])
	require.Len(t, r.Services, 1)
	assert.Equal(t, "whoami2", r.Services[0].Name)

	// Measured in the same run: the container without traefik.enable got no
	// router, since exposedByDefault is off.
	_, ok = DockerRouting(Container{Name: "plain", Labels: map[string]string{}}, false, DefaultDockerRule)
	assert.False(t, ok)
}

// Synthetic: no target showed these; behavior from Traefik's Docker
// provider.
func TestDockerRoutingSynthetic(t *testing.T) {
	_, ok := DockerRouting(Container{Name: "a", Labels: map[string]string{"traefik.enable": "false"}}, true, DefaultDockerRule)
	assert.False(t, ok, "traefik.enable=false overrides exposedByDefault")

	r, ok := DockerRouting(Container{Name: "a", Labels: map[string]string{}}, true, DefaultDockerRule)
	require.True(t, ok, "exposedByDefault routes an unlabelled container")
	assert.Len(t, r.Routers, 1)

	r, ok = DockerRouting(Container{Name: "db", Labels: map[string]string{
		"traefik.tcp.routers.pg.rule":                      "HostSNI(`*`)",
		"traefik.tcp.services.pg.loadbalancer.server.port": "5432",
	}}, true, DefaultDockerRule)
	require.True(t, ok)
	require.Len(t, r.Routers, 1, "TCP-only labels get no HTTP routing")
	assert.Equal(t, "tcp", r.Routers[0].Protocol)
	assert.Len(t, r.Services, 1)

	r, ok = DockerRouting(Container{Name: "multi", Labels: map[string]string{
		"traefik.http.routers.r.rule":                      "Host(`x`)",
		"traefik.http.services.a.loadbalancer.server.port": "80",
		"traefik.http.services.b.loadbalancer.server.port": "81",
	}}, true, DefaultDockerRule)
	require.True(t, ok)
	assert.Empty(t, r.Routers, "a router without a service is dropped when there are several")
	assert.Len(t, r.Services, 2)

	r, ok = DockerRouting(Container{Name: "multi", Labels: map[string]string{
		"traefik.http.services.a.loadbalancer.server.port": "80",
		"traefik.http.services.b.loadbalancer.server.port": "81",
	}}, true, DefaultDockerRule)
	require.True(t, ok)
	assert.Empty(t, r.Routers, "no default router with several services")
}
