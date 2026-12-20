// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	consulapi "github.com/hashicorp/consul/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestServiceInstanceIDCarriesEveryDimension(t *testing.T) {
	// Synthetic: the same service ID on two nodes, and on one node in two
	// Enterprise namespaces, are distinct instances
	base := &consulapi.CatalogService{Node: "node-1", ServiceID: "web-1", Namespace: "default", Partition: "default"}
	otherNode := *base
	otherNode.Node = "node-2"
	otherNs := *base
	otherNs.Namespace = "team-a"
	otherPartition := *base
	otherPartition.Partition = "edge"

	ids := map[string]bool{}
	for _, svc := range []*consulapi.CatalogService{base, &otherNode, &otherNs, &otherPartition} {
		ids[serviceInstanceID(svc)] = true
	}
	assert.Len(t, ids, 4)
}

func TestNodeKey(t *testing.T) {
	// Synthetic: a node imported from a peer may share a local node's name
	assert.NotEqual(t, nodeKey("", "", "node-1"), nodeKey("", "cluster-02", "node-1"))
	assert.NotEqual(t, nodeKey("default", "", "node-1"), nodeKey("edge", "", "node-1"))
	assert.Equal(t, nodeKey("", "", "node-1"), nodeKey("", "", "node-1"))
}

func TestCatalogServiceDecode(t *testing.T) {
	// Synthetic: from https://developer.hashicorp.com/consul/api-docs/catalog#list-nodes-for-service
	client := newRoutedClient(t, map[string]routedResponse{
		"/v1/catalog/service/web-sidecar-proxy": {body: `[
		  {"ID":"40e4a748-2192-161a-0510-9bf59fe950b5","Node":"foobar","Address":"192.168.10.10",
		   "Datacenter":"dc1","TaggedAddresses":{"lan":"192.168.10.10","wan":"10.0.10.10"},
		   "NodeMeta":{"somekey":"somevalue"},"CreateIndex":51,"ModifyIndex":51,
		   "ServiceAddress":"172.17.0.3","ServiceEnableTagOverride":false,
		   "ServiceID":"web-sidecar-proxy-1","ServiceName":"web-sidecar-proxy",
		   "ServicePort":21000,"ServiceMeta":{"web_meta_value":"baz"},
		   "ServiceTags":["tacos"],
		   "ServiceProxy":{"DestinationServiceName":"web","DestinationServiceID":"web-1","LocalServiceAddress":"127.0.0.1","LocalServicePort":8080}}
		]`},
	})
	instances, _, err := client.Catalog().Service("web-sidecar-proxy", "", nil)
	require.NoError(t, err)
	require.Len(t, instances, 1)
	svc := instances[0]
	assert.Equal(t, "web-sidecar-proxy-1", svc.ServiceID)
	assert.Equal(t, 21000, svc.ServicePort)
	require.NotNil(t, svc.ServiceProxy)
	assert.Equal(t, "web", svc.ServiceProxy.DestinationServiceName)
	// the instance links to its node by the same key the node list builds
	assert.Equal(t, nodeKey("", "", "foobar"), nodeKey(svc.Partition, "", svc.Node))
}

func TestAgentNodeMatches(t *testing.T) {
	// Synthetic: the agent's own node next to a same-named node in another
	// partition; no target showed these.
	node := func(name, partition string) *mqlConsulNode {
		return &mqlConsulNode{
			Name:      plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
			Partition: plugin.TValue[string]{Data: partition, State: plugin.StateIsSet},
		}
	}

	assert.True(t, agentNodeMatches(node("web-01", ""), "web-01", ""), "Community Edition")
	assert.True(t, agentNodeMatches(node("web-01", "default"), "web-01", ""),
		"an agent in the default partition may report it as empty")
	assert.True(t, agentNodeMatches(node("web-01", "eu"), "web-01", "eu"))
	assert.False(t, agentNodeMatches(node("web-01", "eu"), "web-01", "default"))
	assert.False(t, agentNodeMatches(node("web-02", ""), "web-01", ""))
}

func TestProxyDestinationKeyMatchesInstanceID(t *testing.T) {
	// Synthetic: a sidecar on node foobar fronting web-1 resolves to the key the
	// list gives the web-1 instance on the same node, and not to web-1 on
	// another node.
	dest := &consulapi.CatalogService{Node: "foobar", ServiceID: "web-1", Namespace: "default", Partition: "default"}
	elsewhere := *dest
	elsewhere.Node = "other"
	key := serviceInstanceKey("default", "default", "foobar", "web-1")
	assert.Equal(t, serviceInstanceID(dest), key)
	assert.NotEqual(t, serviceInstanceID(&elsewhere), key)
}

func TestFetchOrderedKeepsOrderAndBoundsConcurrency(t *testing.T) {
	// Synthetic: later keys finish first, and no more than the worker bound
	// run at once.
	keys := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}
	var inFlight, peak int32
	res, err := fetchOrdered(keys, 3, func(key string) (string, error) {
		n := atomic.AddInt32(&inFlight, 1)
		for {
			p := atomic.LoadInt32(&peak)
			if n <= p || atomic.CompareAndSwapInt32(&peak, p, n) {
				break
			}
		}
		// earlier keys sleep longer, so completion order is reversed
		time.Sleep(time.Duration(len(keys)-strings.Index("abcdefghij", key)) * time.Millisecond)
		atomic.AddInt32(&inFlight, -1)
		return strings.ToUpper(key), nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"}, res)
	assert.LessOrEqual(t, atomic.LoadInt32(&peak), int32(3))
	assert.Greater(t, atomic.LoadInt32(&peak), int32(1), "the calls ran side by side")
}

func TestFetchOrderedReturnsFirstError(t *testing.T) {
	// Synthetic: one name fails; the whole read fails rather than returning
	// a catalog missing that service.
	boom := errors.New("boom")
	res, err := fetchOrdered([]string{"a", "b", "c"}, 2, func(key string) (int, error) {
		if key == "b" {
			return 0, boom
		}
		return 1, nil
	})
	assert.ErrorIs(t, err, boom)
	assert.Nil(t, res)
}

func TestStaleOptions(t *testing.T) {
	// Synthetic: Community Edition scopes pass nil options, Enterprise scopes
	// keep their tenancy.
	assert.True(t, staleOptions(nil).AllowStale)
	opts := staleOptions(&consulapi.QueryOptions{Partition: "eu", Namespace: "team-a"})
	assert.True(t, opts.AllowStale)
	assert.Equal(t, "eu", opts.Partition)
	assert.Equal(t, "team-a", opts.Namespace)
}
