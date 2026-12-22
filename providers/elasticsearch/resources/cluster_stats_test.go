// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/elasticsearch/connection"
)

// clusterAnswering returns a cluster whose API answers each path with the
// given body, and refuses every other path with a 403.
func clusterAnswering(t *testing.T, answers map[string]string) *mqlElasticsearchCluster {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Elastic-Product", "Elasticsearch")
		body, ok := answers[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conf := &inventory.Config{
		Type:    "elasticsearch",
		Options: map[string]string{"host": host, "port": port, "scheme": "http"},
	}
	conn, err := connection.NewElasticsearchConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	if err != nil {
		t.Fatal(err)
	}
	return &mqlElasticsearchCluster{
		__id:       "elasticsearch/cluster/test",
		MqlRuntime: plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil),
	}
}

func wantForbidden(t *testing.T, field string, err error, permission string) {
	t.Helper()
	var e *llx.Error
	if !errors.Is(err, llx.ErrForbidden) || !errors.As(err, &e) || len(e.Permissions) != 1 || e.Permissions[0] != permission {
		t.Errorf("%s refused = %v, want forbidden naming %s", field, err, permission)
	}
}

func TestIndexTotals(t *testing.T) {
	// Measured: elasticsearch:9.2.0 container, 2026-12-22.
	c := clusterAnswering(t, map[string]string{
		"/_cluster/stats": `{"_nodes":{"total":1,"successful":1,"failed":0},"indices":{"count":3,"store":{"size_in_bytes":67596}}}`,
	})
	if n, err := c.indexCount(); err != nil || n != 3 {
		t.Errorf("indexCount = %d, %v; want 3", n, err)
	}
	if n, err := c.indexStoreSizeBytes(); err != nil || n != 67596 {
		t.Errorf("indexStoreSizeBytes = %d, %v; want 67596", n, err)
	}

	// Synthetic: one node of two did not answer; no target showed this.
	c = clusterAnswering(t, map[string]string{
		"/_cluster/stats": `{"_nodes":{"total":2,"successful":1,"failed":1},"indices":{"count":3,"store":{"size_in_bytes":67596}}}`,
	})
	if _, err := c.indexCount(); err != nil || !c.IndexCount.IsNull() {
		t.Errorf("indexCount with a node missing: null %v, %v", c.IndexCount.IsNull(), err)
	}
	if _, err := c.indexStoreSizeBytes(); err != nil || !c.IndexStoreSizeBytes.IsNull() {
		t.Errorf("indexStoreSizeBytes with a node missing: null %v, %v", c.IndexStoreSizeBytes.IsNull(), err)
	}

	c = clusterAnswering(t, nil)
	_, err := c.indexCount()
	wantForbidden(t, "indexCount", err, "monitor")
	_, err = c.indexStoreSizeBytes()
	wantForbidden(t, "indexStoreSizeBytes", err, "monitor")
}

func TestUnassignedReplicaShardCount(t *testing.T) {
	// The state is only answered where the health answer cannot tell primary
	// and replica shards apart; elsewhere asking for it is refused and fails.
	for _, tc := range []struct {
		name    string
		answers map[string]string
		want    int64
	}{
		{
			// Measured: elasticsearch:9.2.0 container, 2026-12-22, with an
			// index no node may hold.
			name:    "red, primaries counted",
			answers: map[string]string{"/_cluster/health": `{"status":"red","unassigned_shards":6,"unassigned_primary_shards":2}`},
			want:    4,
		},
		{
			// Synthetic: the same cluster on a release without
			// unassigned_primary_shards. The state answer is measured.
			name: "red, primaries not counted",
			answers: map[string]string{
				"/_cluster/health":              `{"status":"red","unassigned_shards":6}`,
				"/_cluster/state/routing_nodes": `{"routing_nodes":{"unassigned":[{"primary":true},{"primary":false},{"primary":true},{"primary":false},{"primary":false},{"primary":false}]}}`,
			},
			want: 4,
		},
		{
			// Synthetic: yellow says every primary is assigned.
			name:    "yellow, primaries not counted",
			answers: map[string]string{"/_cluster/health": `{"status":"yellow","unassigned_shards":2}`},
			want:    2,
		},
		{
			// Measured: the same container before the indices were created.
			name:    "green",
			answers: map[string]string{"/_cluster/health": `{"status":"green","unassigned_shards":0,"unassigned_primary_shards":0}`},
			want:    0,
		},
	} {
		c := clusterAnswering(t, tc.answers)
		if n, err := c.unassignedReplicaShardCount(); err != nil || n != tc.want {
			t.Errorf("%s: %d, %v; want %d", tc.name, n, err, tc.want)
		}
	}

	_, err := clusterAnswering(t, nil).unassignedReplicaShardCount()
	wantForbidden(t, "unassignedReplicaShardCount", err, "monitor")
}
