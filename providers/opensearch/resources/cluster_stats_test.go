// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"go.mondoo.com/mql/llx"
)

// clusterAnswering returns a cluster whose API answers each path with the
// given body, and refuses every other path with a 403.
func clusterAnswering(t *testing.T, answers map[string]string) *mqlOpensearchCluster {
	t.Helper()
	runtime := newNodesTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body, ok := answers[r.URL.Path]
		switch {
		case ok:
		case r.URL.Path == "/":
			body = syntheticRootInfo
		default:
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte(body))
	})
	return &mqlOpensearchCluster{__id: "opensearch/cluster/test", MqlRuntime: runtime}
}

func wantForbidden(t *testing.T, field string, err error, permission string) {
	t.Helper()
	var e *llx.Error
	if !errors.Is(err, llx.ErrForbidden) || !errors.As(err, &e) || len(e.Permissions) != 1 || e.Permissions[0] != permission {
		t.Errorf("%s refused = %v, want forbidden naming %s", field, err, permission)
	}
}

func TestIndexTotals(t *testing.T) {
	// Measured: opensearch:3.10.1 container, 2026-12-22.
	c := clusterAnswering(t, map[string]string{
		"/_cluster/stats": `{"_nodes":{"total":1,"successful":1,"failed":0},"indices":{"count":3,"store":{"size_in_bytes":239241}}}`,
	})
	n, err := c.indexCount()
	mustNoErr(t, err)
	wantEqual(t, "indexCount", int64(3), n)
	n, err = c.indexStoreSizeBytes()
	mustNoErr(t, err)
	wantEqual(t, "indexStoreSizeBytes", int64(239241), n)

	// Synthetic: one node of two did not answer; no target showed this.
	c = clusterAnswering(t, map[string]string{
		"/_cluster/stats": `{"_nodes":{"total":2,"successful":1,"failed":1},"indices":{"count":3,"store":{"size_in_bytes":239241}}}`,
	})
	_, err = c.indexCount()
	mustNoErr(t, err)
	_, err = c.indexStoreSizeBytes()
	mustNoErr(t, err)
	if !c.IndexCount.IsNull() || !c.IndexStoreSizeBytes.IsNull() {
		t.Errorf("totals with a node missing = %+v, %+v; want null", c.IndexCount, c.IndexStoreSizeBytes)
	}

	c = clusterAnswering(t, nil)
	_, err = c.indexCount()
	wantForbidden(t, "indexCount", err, "cluster_monitor")
	_, err = c.indexStoreSizeBytes()
	wantForbidden(t, "indexStoreSizeBytes", err, "cluster_monitor")
}

func TestUnassignedReplicaShardCount(t *testing.T) {
	// The state is only answered for the red cluster; elsewhere asking for it
	// is refused and fails.
	for _, tc := range []struct {
		name    string
		answers map[string]string
		want    int64
	}{
		{
			// Measured: opensearch:3.10.1 container, 2026-12-22, with an index
			// no node may hold.
			name: "red",
			answers: map[string]string{
				"/_cluster/health":              `{"status":"red","unassigned_shards":6}`,
				"/_cluster/state/routing_nodes": `{"routing_nodes":{"unassigned":[{"primary":false},{"primary":false},{"primary":true},{"primary":false},{"primary":true},{"primary":false}]}}`,
			},
			want: 4,
		},
		{
			// Synthetic: yellow says every primary is assigned.
			name:    "yellow",
			answers: map[string]string{"/_cluster/health": `{"status":"yellow","unassigned_shards":2}`},
			want:    2,
		},
		{
			// Measured: the same container before the indices were created.
			name:    "green",
			answers: map[string]string{"/_cluster/health": `{"status":"green","unassigned_shards":0}`},
			want:    0,
		},
	} {
		n, err := clusterAnswering(t, tc.answers).unassignedReplicaShardCount()
		mustNoErr(t, err)
		wantEqual(t, tc.name, tc.want, n)
	}

	_, err := clusterAnswering(t, nil).unassignedReplicaShardCount()
	wantForbidden(t, "unassignedReplicaShardCount", err, "cluster_monitor")
}
