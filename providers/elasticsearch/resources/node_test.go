// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"reflect"
	"testing"
)

func TestNodes(t *testing.T) {
	c := clusterAnswering(t, map[string]string{
		// Measured: node 17Ij, from an elasticsearch:9.2.0 container,
		// 2026-12-22, with the roles shortened. Synthetic: node aA1, which
		// reports no HTTP API.
		"/_nodes/http": `{"_nodes":{"total":2,"successful":2,"failed":0},"nodes":{
			"aA1":{"name":"es-1","version":"9.2.0","roles":[]},
			"17Ij":{"name":"42b167880fdf","version":"9.2.0","roles":["data","master"],
				"http":{"bound_address":["[::]:9200"],"publish_address":"172.17.0.3:9200","max_content_length_in_bytes":104857600}}}}`,
	})
	list, err := c.nodes()
	if err != nil || len(list) != 2 {
		t.Fatalf("nodes = %v, %v; want 2", list, err)
	}
	n := list[0].(*mqlElasticsearchNode)
	if n.Id.Data != "17Ij" || n.Name.Data != "42b167880fdf" || n.Version.Data != "9.2.0" ||
		!reflect.DeepEqual(n.Roles.Data, []any{"data", "master"}) {
		t.Errorf("node = %v %v %v %v", n.Id.Data, n.Name.Data, n.Version.Data, n.Roles.Data)
	}
	if !reflect.DeepEqual(n.HttpBoundAddresses.Data, []any{"[::]:9200"}) || n.HttpPublishAddress.Data != "172.17.0.3:9200" {
		t.Errorf("addresses = %v, %v", n.HttpBoundAddresses.Data, n.HttpPublishAddress.Data)
	}
	silent := list[1].(*mqlElasticsearchNode)
	if !silent.HttpBoundAddresses.IsNull() || !silent.HttpPublishAddress.IsNull() {
		t.Errorf("node without an HTTP section = %+v, %+v; want null", silent.HttpBoundAddresses, silent.HttpPublishAddress)
	}

	_, err = clusterAnswering(t, nil).nodes()
	wantForbidden(t, "nodes", err, "monitor")
}
