// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/opensearch/connection"
)

// Synthetic: GET /, which the client reads before its first request.
const syntheticRootInfo = `{"cluster_name": "test", "version": {"number": "3.1.0", "distribution": "opensearch"}}`

// Synthetic: GET /_nodes/process,http filtered to the fields read, shaped like
// the nodes info API reference; no target showed these values. The http
// section of os-data-1 is measured: opensearch:3.10.1 container, 2026-12-22.
const syntheticNodesInfo = `{
  "_nodes": {"total": 2, "successful": 2, "failed": 0},
  "nodes": {
    "nB2": {"name": "os-data-1", "host": "10.0.0.12", "ip": "10.0.0.12", "roles": ["data", "ingest"], "version": "3.1.0",
      "http": {"bound_address": ["[::]:9200"], "publish_address": "172.17.0.4:9200", "max_content_length_in_bytes": 104857600}},
    "aA1": {"name": "os-manager-0", "host": "os-manager-0.example.com", "ip": "10.0.0.11", "roles": ["cluster_manager"], "version": "3.1.0"}
  }
}`

// Synthetic: GET /_nodes/stats/indexing_pressure filtered to that section,
// with the keys of the nodes stats API reference. Every value is distinct so
// a reader that picks the wrong key fails. os-manager-0 reports no section;
// no target showed these values.
const syntheticNodesIndexingPressure = `{
  "_nodes": {"total": 2, "successful": 2, "failed": 0},
  "nodes": {
    "nB2": {"indexing_pressure": {"memory": {
      "current": {"combined_coordinating_and_primary_in_bytes": 5, "coordinating_in_bytes": 2, "primary_in_bytes": 3, "replica_in_bytes": 4, "all_in_bytes": 9},
      "total": {"combined_coordinating_and_primary_in_bytes": 50, "coordinating_in_bytes": 20, "primary_in_bytes": 30, "replica_in_bytes": 40, "all_in_bytes": 90,
                "coordinating_rejections": 7, "primary_rejections": 8, "replica_rejections": 11},
      "limit_in_bytes": 53687091
    }}},
    "aA1": {}
  }
}`

func mustNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantEqual(t *testing.T, label string, want, got any) {
	t.Helper()
	if !reflect.DeepEqual(want, got) {
		t.Errorf("%s: want %#v, got %#v", label, want, got)
	}
}

func newNodesTestRuntime(t *testing.T, handler http.HandlerFunc) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	mustNoErr(t, err)
	conf := &inventory.Config{
		Type:    "opensearch",
		Options: map[string]string{"host": host, "port": port, "scheme": "http"},
	}
	conn, err := connection.NewOpensearchConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	mustNoErr(t, err)
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

func TestClusterNodesWithIndexingPressure(t *testing.T) {
	var statsCalls atomic.Int32
	runtime := newNodesTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(syntheticRootInfo))
		case "/_nodes/process,http":
			if !strings.Contains(r.URL.Query().Get("filter_path"), "nodes.*.version") {
				t.Errorf("nodes info request without filter_path: %s", r.URL.RawQuery)
			}
			_, _ = w.Write([]byte(syntheticNodesInfo))
		case "/_nodes/stats/indexing_pressure":
			statsCalls.Add(1)
			_, _ = w.Write([]byte(syntheticNodesIndexingPressure))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	cluster, err := CreateResource(runtime, "opensearch.cluster", map[string]*llx.RawData{
		"__id": llx.StringData("opensearch/cluster/test"),
	})
	mustNoErr(t, err)

	list, err := cluster.(*mqlOpensearchCluster).nodes()
	mustNoErr(t, err)
	if len(list) != 2 {
		t.Fatalf("want 2 nodes, got %d", len(list))
	}

	manager := list[0].(*mqlOpensearchNode)
	data := list[1].(*mqlOpensearchNode)
	wantEqual(t, "manager.Id.Data", "aA1", manager.Id.Data)
	wantEqual(t, "manager.Name.Data", "os-manager-0", manager.Name.Data)
	wantEqual(t, "manager.Host.Data", "os-manager-0.example.com", manager.Host.Data)
	wantEqual(t, "manager.Ip.Data", "10.0.0.11", manager.Ip.Data)
	wantEqual(t, "manager.Roles.Data", []any{"cluster_manager"}, manager.Roles.Data)
	wantEqual(t, "manager.Version.Data", "3.1.0", manager.Version.Data)
	wantEqual(t, "data.Roles.Data", []any{"data", "ingest"}, data.Roles.Data)

	wantEqual(t, "data.HttpBoundAddresses.Data", []any{"[::]:9200"}, data.HttpBoundAddresses.Data)
	wantEqual(t, "data.HttpPublishAddress.Data", "172.17.0.4:9200", data.HttpPublishAddress.Data)
	if !manager.HttpBoundAddresses.IsNull() || !manager.HttpPublishAddress.IsNull() {
		t.Errorf("a node without an http section = %+v, %+v; want null", manager.HttpBoundAddresses, manager.HttpPublishAddress)
	}

	read := func(f func() (int64, error)) int64 {
		v, err := f()
		mustNoErr(t, err)
		return v
	}
	wantEqual(t, "read(data.indexingPressureLimitBytes)", int64(53687091), read(data.indexingPressureLimitBytes))
	wantEqual(t, "read(data.indexingPressureCurrentBytes)", int64(9), read(data.indexingPressureCurrentBytes))
	wantEqual(t, "read(data.indexingPressureCurrentCoordinatingBytes)", int64(2), read(data.indexingPressureCurrentCoordinatingBytes))
	wantEqual(t, "read(data.indexingPressureCurrentPrimaryBytes)", int64(3), read(data.indexingPressureCurrentPrimaryBytes))
	wantEqual(t, "read(data.indexingPressureCurrentReplicaBytes)", int64(4), read(data.indexingPressureCurrentReplicaBytes))
	wantEqual(t, "read(data.indexingPressureCoordinatingRejections)", int64(7), read(data.indexingPressureCoordinatingRejections))
	wantEqual(t, "read(data.indexingPressurePrimaryRejections)", int64(8), read(data.indexingPressurePrimaryRejections))
	wantEqual(t, "read(data.indexingPressureReplicaRejections)", int64(11), read(data.indexingPressureReplicaRejections))

	// A node without an indexing pressure section reads null, not zero.
	_, err = manager.indexingPressureLimitBytes()
	mustNoErr(t, err)
	wantEqual(t, "manager.IndexingPressureLimitBytes.State", plugin.StateIsSet|plugin.StateIsNull, manager.IndexingPressureLimitBytes.State)
	_, err = manager.indexingPressureCoordinatingRejections()
	mustNoErr(t, err)
	wantEqual(t, "manager.IndexingPressureCoordinatingRejections.State", plugin.StateIsSet|plugin.StateIsNull, manager.IndexingPressureCoordinatingRejections.State)

	// The nodes of one listing share a single stats request.
	wantEqual(t, "stats requests", int32(1), statsCalls.Load())
}

func TestClusterNodesRefusal(t *testing.T) {
	// Synthetic: a credential without cluster_monitor; no target showed this.
	runtime := newNodesTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(syntheticRootInfo))
			return
		}
		if r.URL.Path != "/_nodes/process,http" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"reason":"no permissions for [cluster:monitor/nodes/info]"}}`))
	})
	cluster, err := CreateResource(runtime, "opensearch.cluster", map[string]*llx.RawData{
		"__id": llx.StringData("opensearch/cluster/test"),
	})
	mustNoErr(t, err)

	_, err = cluster.(*mqlOpensearchCluster).nodes()
	if !errors.Is(err, llx.ErrForbidden) {
		t.Errorf("want a forbidden error, got %v", err)
	}
}
