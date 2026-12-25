// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"go.mondoo.com/mql/providers/k8s/connection/shared/resources"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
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

// writeGKECredentials writes a service account key whose tokens tokenURL
// mints, and returns its path.
func writeGKECredentials(t *testing.T, tokenURL string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	raw, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"client_email":   "scanner@example.com",
		"private_key_id": "1",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"token_uri":      tokenURL,
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "credentials.json")
	require.NoError(t, os.WriteFile(path, raw, 0o600))
	return path
}

// Each asset of a scan makes its own connection. They share one authenticated
// client, so the token is minted once and every request carries it.
//
// Synthetic: a fake API server and token endpoint, no GKE cluster.
func TestNewConnectionAuthenticatesOncePerCluster(t *testing.T) {
	var tokens, unauthenticated, connections atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/token" {
			fmt.Fprintf(w, `{"access_token":"tok-%d","token_type":"Bearer","expires_in":3600}`, tokens.Add(1))
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			unauthenticated.Add(1)
		}
		switch r.URL.Path {
		case "/version":
			fmt.Fprint(w, `{"gitVersion":"v1.38.0"}`)
		case "/api/v1/namespaces":
			fmt.Fprint(w, `{"kind":"NamespaceList","apiVersion":"v1","items":[{"metadata":{"name":"team-a"}}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	// client-go drops the credentials of a kubeconfig for a plain http server.
	srv.StartTLS()
	defer srv.Close()
	// The token endpoint is reached with the system's certificates.
	tokenSrv := httptest.NewServer(srv.Config.Handler)
	defer tokenSrv.Close()

	kubeconfig := filepath.Join(t.TempDir(), "config")
	require.NoError(t, os.WriteFile(kubeconfig, []byte(`apiVersion: v1
kind: Config
current-context: gke
clusters: [{name: gke-cluster, cluster: {server: "`+srv.URL+`", insecure-skip-tls-verify: true}}]
contexts: [{name: gke, context: {cluster: gke-cluster, user: gke}}]
users:
- name: gke
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: gke-gcloud-auth-plugin
      interactiveMode: Never
`), 0o600))
	t.Setenv("KUBECONFIG", kubeconfig)
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeGKECredentials(t, tokenSrv.URL+"/token"))

	cache := resources.NewDiscoveryCache()
	for i := range 3 {
		asset := &inventory.Asset{Connections: []*inventory.Config{{Options: map[string]string{}}}}
		conn, err := NewConnection(uint32(i), asset, cache)
		require.NoError(t, err)
		nss, err := conn.Namespaces()
		require.NoError(t, err)
		require.Len(t, nss, 1)
		assert.Equal(t, "K8s Cluster gke-cluster", conn.Name())
	}
	assert.Equal(t, int32(1), tokens.Load(), "one token for all connections")
	assert.Zero(t, unauthenticated.Load(), "every request carries the token")
	assert.Equal(t, int32(1), connections.Load(), "one TLS connection for all connections")
}

// Two contexts for one server and user can differ only in the proxy that leads
// to it. Each must connect through its own.
//
// Synthetic: two fake proxies that answer for an API server that does not exist.
func TestNewConnectionUsesProxyOfContext(t *testing.T) {
	proxy := func(requests *atomic.Int32) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "cluster.invalid", r.Host)
			requests.Add(1)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"gitVersion":"v1.38.0"}`)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	var viaA, viaB atomic.Int32
	kubeconfig := filepath.Join(t.TempDir(), "config")
	require.NoError(t, os.WriteFile(kubeconfig, []byte(`apiVersion: v1
kind: Config
current-context: a
clusters:
- {name: a, cluster: {server: "http://cluster.invalid", proxy-url: "`+proxy(&viaA)+`"}}
- {name: b, cluster: {server: "http://cluster.invalid", proxy-url: "`+proxy(&viaB)+`"}}
contexts:
- {name: a, context: {cluster: a, user: u}}
- {name: b, context: {cluster: b, user: u}}
users: [{name: u, user: {}}]
`), 0o600))
	t.Setenv("KUBECONFIG", kubeconfig)

	cache := resources.NewDiscoveryCache()
	connect := func(contextName string) {
		asset := &inventory.Asset{Connections: []*inventory.Config{{Options: map[string]string{shared.OPTION_CONTEXT: contextName}}}}
		_, err := NewConnection(1, asset, cache)
		require.NoError(t, err)
	}
	connect("") // the current context, a
	first := viaA.Load()
	assert.Positive(t, first)
	connect("a")
	assert.Equal(t, first, viaA.Load(), "the same cluster shares its client")
	assert.Zero(t, viaB.Load())
	connect("b")
	assert.Positive(t, viaB.Load(), "context b goes through its own proxy")
	assert.Equal(t, first, viaA.Load())
}

func TestClusterProxyURL(t *testing.T) {
	cfg := &clientcmdapi.Config{
		Contexts: map[string]*clientcmdapi.Context{"no-cluster": {Cluster: "gone"}},
	}
	assert.Empty(t, clusterProxyURL(cfg, ""), "no current context")
	assert.Empty(t, clusterProxyURL(cfg, "gone"), "no such context")
	assert.Empty(t, clusterProxyURL(cfg, "no-cluster"), "no such cluster")
}
