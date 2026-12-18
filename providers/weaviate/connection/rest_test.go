// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decodeClass(t *testing.T, body string) *Class {
	t.Helper()
	var class Class
	require.NoError(t, json.Unmarshal([]byte(body), &class))
	return &class
}

// Synthetic: classes shaped after the server's class JSON; no live server was
// checked. A block the server leaves out decodes as nil, never as a zero
// value, because the resources report its settings as null.
func TestClassDecodesAbsentBlocksAsNil(t *testing.T) {
	class := decodeClass(t, `{"class": "Plain"}`)
	assert.Equal(t, "Plain", class.Class)
	assert.Empty(t, class.Vectorizer, "no vectorizer")
	assert.Empty(t, class.VectorIndexType)
	assert.Nil(t, class.VectorIndexConfig)
	assert.Nil(t, class.ModuleConfig)
	assert.Nil(t, class.VectorConfig)
	assert.Nil(t, class.ReplicationConfig)
	assert.Nil(t, class.ObjectTTLConfig, "no objectTtlConfig")
	assert.Nil(t, class.MultiTenancyConfig)
}

func TestClassAsyncReplicationPresence(t *testing.T) {
	cases := map[string]bool{
		`{"class": "A", "replicationConfig": {"factor": 1}}`:                                       false,
		`{"class": "A", "replicationConfig": {"factor": 1, "asyncConfig": null}}`:                  false,
		`{"class": "A", "replicationConfig": {"factor": 1, "asyncConfig": {}}}`:                    true,
		`{"class": "A", "replicationConfig": {"factor": 3, "asyncConfig": {"maxWorkers": 4}}}`:     true,
		`{"class": "A", "replicationConfig": {"factor": 3, "asyncConfig": {"frequency": 5000.5}}}`: true,
	}
	for body, present := range cases {
		class := decodeClass(t, body)
		require.NotNil(t, class.ReplicationConfig, body)
		assert.Equal(t, present, class.ReplicationConfig.AsyncConfig != nil, body)
	}
}

// Measured shape: the keys GET /v1/schema returns on Weaviate 1.38.9, as in
// the resources tests; the values here are synthetic.
func TestClassDecodesEveryReadField(t *testing.T) {
	class := decodeClass(t, `{
	  "class": "Article", "description": "news",
	  "vectorizer": "text2vec-openai",
	  "moduleConfig": {"text2vec-openai": {"model": "m"}},
	  "vectorIndexType": "hnsw", "vectorIndexConfig": {"distance": "cosine"},
	  "vectorConfig": {"title": {"vectorizer": {"none": {}}, "vectorIndexType": "flat", "vectorIndexConfig": {"distance": "dot"}}},
	  "multiTenancyConfig": {"enabled": true, "autoTenantCreation": true, "autoTenantActivation": true},
	  "replicationConfig": {"factor": 3, "deletionStrategy": "TimeBasedResolution"},
	  "objectTtlConfig": {"enabled": true, "defaultTtl": 86400, "deleteOn": "_creationTimeUnix"}
	}`)
	assert.Equal(t, "news", class.Description)
	assert.Equal(t, "text2vec-openai", class.Vectorizer)
	assert.Equal(t, map[string]any{"text2vec-openai": map[string]any{"model": "m"}}, class.ModuleConfig)
	assert.Equal(t, "hnsw", class.VectorIndexType)
	assert.Equal(t, map[string]any{"distance": "cosine"}, class.VectorIndexConfig)
	assert.Equal(t, VectorConfig{
		Vectorizer:        map[string]any{"none": map[string]any{}},
		VectorIndexType:   "flat",
		VectorIndexConfig: map[string]any{"distance": "dot"},
	}, class.VectorConfig["title"])
	assert.Equal(t, &MultiTenancyConfig{Enabled: true, AutoTenantCreation: true, AutoTenantActivation: true}, class.MultiTenancyConfig)
	assert.Equal(t, int64(3), class.ReplicationConfig.Factor)
	assert.Equal(t, "TimeBasedResolution", class.ReplicationConfig.DeletionStrategy)
	assert.Equal(t, &ObjectTTLConfig{Enabled: true, DefaultTTL: 86400, DeleteOn: "_creationTimeUnix"}, class.ObjectTTLConfig)
}

// Synthetic: a backup list shaped after the server's backup list JSON; no
// live server was checked. The size keeps every digit of the server's
// float64, which a float32 would round.
func TestBackupDecoding(t *testing.T) {
	var backups []*Backup
	require.NoError(t, json.Unmarshal([]byte(`[
	  {"id": "b1", "status": "SUCCESS", "startedAt": "2026-11-01T02:00:00.123Z", "completedAt": "2026-11-01T02:05:00Z", "size": 0.123456789012345, "classes": ["Article"]},
	  {"id": "b2", "status": "STARTED", "startedAt": null},
	  null
	]`), &backups))
	require.Len(t, backups, 3)

	b := backups[0]
	assert.Equal(t, 0.123456789012345, b.Size)
	assert.NotEqual(t, float64(float32(b.Size)), b.Size, "the fixture must be a value float32 cannot hold")
	assert.Equal(t, time.Date(2026, 11, 1, 2, 0, 0, 123e6, time.UTC), time.Time(b.StartedAt).UTC())
	assert.Equal(t, time.Date(2026, 11, 1, 2, 5, 0, 0, time.UTC), time.Time(b.CompletedAt).UTC())
	assert.Equal(t, []string{"Article"}, b.Classes)

	assert.True(t, time.Time(backups[1].StartedAt).IsZero(), "a null time is the zero time")
	assert.True(t, time.Time(backups[1].CompletedAt).IsZero(), "an absent time is the zero time")
	assert.Zero(t, backups[1].Size)
	assert.Nil(t, backups[2])
}

// Synthetic: the discovery document as a server with OIDC sends it, and the
// 404 a server without OIDC answers; no live server was checked here (the
// resources tests carry the measured bodies).
func TestOpenIDConfiguration(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/v1/.well-known/openid-configuration", r.URL.Path)
			_, _ = w.Write([]byte(`{"href": "https://issuer.example/.well-known/openid-configuration", "clientId": "wv"}`))
		}))
		defer srv.Close()
		oidc, err := testServerConnection(t, srv, "").OpenIDConfiguration(t.Context())
		require.NoError(t, err)
		require.NotNil(t, oidc)
		assert.Equal(t, "https://issuer.example/.well-known/openid-configuration", oidc.Href)
		assert.Equal(t, "wv", oidc.ClientID)
	})
	t.Run("not configured", func(t *testing.T) {
		oidc, err := testServerConnection(t, statusServer(t, http.StatusNotFound, ""), "").OpenIDConfiguration(t.Context())
		require.NoError(t, err)
		assert.Nil(t, oidc)
	})
	t.Run("refused", func(t *testing.T) {
		_, err := testServerConnection(t, statusServer(t, http.StatusForbidden, "no"), "").OpenIDConfiguration(t.Context())
		require.Error(t, err)
	})
}

// Synthetic: the paths the REST reads request; no live server was checked.
func TestRESTPaths(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.URL.EscapedPath())
		assert.Equal(t, "Bearer secret", r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/v1/schema":
			_, _ = w.Write([]byte(`{"classes": []}`))
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	defer srv.Close()
	c := testServerConnection(t, srv, "secret")

	_, err := c.Schema(t.Context())
	require.NoError(t, err)
	_, err = c.Tenants(t.Context(), "Article")
	require.NoError(t, err)
	_, err = c.Backups(t.Context(), "s3")
	require.NoError(t, err)
	_, err = c.KnownGroups(t.Context(), "oidc")
	require.NoError(t, err)
	assert.Equal(t, []string{"/v1/schema", "/v1/schema/Article/tenants", "/v1/backups/s3", "/v1/authz/groups/oidc"}, got)
}

// The Go client requires a gRPC port, but no read the provider makes uses
// gRPC. Synthetic: a server that serves REST only, with nothing listening for
// gRPC; no live server was checked.
func TestClientReadsNeedNoGRPC(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		switch r.URL.Path {
		case "/v1/meta":
			_, _ = w.Write([]byte(`{"version":"1.38.0","hostname":"http://[::]:8080","modules":{"backup-s3":{}}}`))
		case "/v1/nodes":
			assert.Equal(t, "verbose", r.URL.Query().Get("output"))
			_, _ = w.Write([]byte(`{"nodes":[{"name":"node1","status":"HEALTHY","stats":{"shardCount":2,"objectCount":7}}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	c := testServerConnection(t, srv, "")

	meta, err := c.Metadata(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "1.38.0", meta.Version)
	assert.Equal(t, "http://[::]:8080", meta.Hostname)
	assert.Equal(t, map[string]any{"backup-s3": map[string]any{}}, meta.Modules)

	nodes, err := c.Nodes(t.Context())
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	assert.Equal(t, int32(2), nodes[0].Stats.ShardCount)
	assert.Equal(t, int64(7), nodes[0].Stats.ObjectCount)
}

// An IPv6 literal host reaches the server: the Go client joins host and port
// with a bare colon, so the connection brackets the literal for it.
func TestClientIPv6Host(t *testing.T) {
	l, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"version":"1.38.0"}`))
	}))
	srv.Listener = l
	srv.Start()
	defer srv.Close()

	port := l.Addr().(*net.TCPAddr).Port
	c := &WeaviateConnection{scheme: "http", host: "::1", port: port}
	assert.Equal(t, "http://[::1]:"+strconv.Itoa(port), c.ServerID())
	meta, err := c.Metadata(t.Context())
	require.NoError(t, err)
	assert.Equal(t, "1.38.0", meta.Version)
}
