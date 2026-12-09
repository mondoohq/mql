// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
)

const twoClusterKubeconfig = `apiVersion: v1
kind: Config
current-context: dev
clusters:
- name: dev-cluster
  cluster:
    server: https://dev.example.com:6443
- name: prod-cluster
  cluster:
    server: https://prod.example.com:6443
contexts:
- name: dev
  context:
    cluster: dev-cluster
    user: dev-user
- name: prod
  context:
    cluster: prod-cluster
    user: prod-user
users:
- name: dev-user
  user: {}
- name: prod-user
  user: {}
`

func writeKubeconfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	require.NoError(t, os.WriteFile(path, []byte(twoClusterKubeconfig), 0o600))
	return path
}

// TestBuildConfigFromFlagsContext pins that the requested context selects the
// cluster. Passing an empty context used to be the only thing the connection
// ever did, so --context prod silently scanned whatever current-context was
// while still labelling the asset "prod".
func TestBuildConfigFromFlagsContext(t *testing.T) {
	path := writeKubeconfig(t)

	tests := []struct {
		name       string
		context    string
		wantServer string
	}{
		{name: "no context falls back to current-context", context: "", wantServer: "https://dev.example.com:6443"},
		{name: "explicit context selects its cluster", context: "prod", wantServer: "https://prod.example.com:6443"},
		{name: "explicit current-context is still honored", context: "dev", wantServer: "https://dev.example.com:6443"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _, err := buildConfigFromFlags("", path, tt.context)
			require.NoError(t, err)
			assert.Equal(t, tt.wantServer, cfg.Host)
		})
	}
}

// TestBuildConfigFromFlagsUnknownContext pins that a context that is not in the
// kubeconfig is an error. It used to be accepted, and the scan silently ran
// against current-context under the requested name.
func TestBuildConfigFromFlagsUnknownContext(t *testing.T) {
	path := writeKubeconfig(t)

	_, _, err := buildConfigFromFlags("", path, "does-not-exist")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "does-not-exist")
}

func TestAPIServerEndpoint(t *testing.T) {
	cases := []struct {
		name       string
		host       string
		serverName string
		want       shared.APIServerEndpoint
		ok         bool
	}{
		// Measured: the server URL kind v1.37.0 wrote to its kubeconfig, 2026-12-09.
		{"kind", "https://127.0.0.1:57916", "", shared.APIServerEndpoint{Host: "127.0.0.1", Port: 57916}, true},
		// Synthetic: the in-cluster host client-go builds from
		// KUBERNETES_SERVICE_HOST, without a scheme.
		{"bare host", "10.96.0.1:443", "", shared.APIServerEndpoint{Host: "10.96.0.1", Port: 443}, true},
		// Synthetic: a hostname is sent as the server name; https defaults to 443.
		{"hostname", "https://api.example.com", "", shared.APIServerEndpoint{Host: "api.example.com", Port: 443, ServerName: "api.example.com"}, true},
		// Synthetic: tls-server-name in the kubeconfig overrides the host.
		{"tls server name", "https://10.0.0.1:6443", "kubernetes", shared.APIServerEndpoint{Host: "10.0.0.1", Port: 6443, ServerName: "kubernetes"}, true},
		// Synthetic: a path prefix, as a proxy URL carries, is dropped.
		{"path", "https://[2001:db8::1]:8443/k8s/clusters/c-1", "", shared.APIServerEndpoint{Host: "2001:db8::1", Port: 8443}, true},
		// Synthetic: no TLS endpoint.
		{"http", "http://localhost:8080", "", shared.APIServerEndpoint{}, false},
		{"bad port", "https://host:99999", "", shared.APIServerEndpoint{}, false},
		{"empty", "", "", shared.APIServerEndpoint{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := apiServerEndpoint(tc.host, tc.serverName)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}
