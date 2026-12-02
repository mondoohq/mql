// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"
	"sync/atomic"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
)

type mqlK8sInternal struct {
	lock                   sync.Mutex
	nodesByName            map[string]*mqlK8sNode
	serviceAccountsByName  map[string]*mqlK8sServiceaccount
	runtimeImageLookupLock sync.Mutex
	runtimeImageLookup     *runtimeImageClusterLookup
	// listIndexes holds, for each resource list, its objects keyed by
	// namespace and name (see objectIndex).
	listIndexes map[*plugin.TValue[[]any]]map[string]plugin.Resource
	// podExposures holds, for each pod id, the positions of the network
	// exposures that route to it (see exposurePositionsByPod).
	podExposures map[string][]int
	// indexes holds the traversal indexes built by cachedIndex, by name.
	indexes sync.Map
	// allNamespaces marks the root k8sAllNamespacesRoot returns, whose lists
	// of the kinds a Gateway's relationships read cross the connection's
	// namespace scope.
	allNamespaces atomic.Bool
}

// objectIndex returns the objects of list keyed by keyOf, built once per
// list. NewResource runs a kind's init before it consults the resource cache,
// so pod.replicaSet, pod.serviceAccount and every other lookup by name would
// otherwise scan the whole list each time: O(pods x objects) over a scan.
// When two objects share a key the first one is kept, as a scan of the list
// would find it first.
func (k *mqlK8s) objectIndex(list *plugin.TValue[[]any], keyOf func(plugin.Resource) (string, bool)) map[string]plugin.Resource {
	k.lock.Lock()
	defer k.lock.Unlock()
	if idx, ok := k.listIndexes[list]; ok {
		return idx
	}
	idx := make(map[string]plugin.Resource, len(list.Data))
	for _, entry := range list.Data {
		res, ok := entry.(plugin.Resource)
		if !ok {
			continue
		}
		key, ok := keyOf(res)
		if !ok {
			continue
		}
		if _, dup := idx[key]; !dup {
			idx[key] = res
		}
	}
	if k.listIndexes == nil {
		k.listIndexes = map[*plugin.TValue[[]any]]map[string]plugin.Resource{}
	}
	k.listIndexes[list] = idx
	return idx
}

func (k *mqlK8s) serverVersion() (any, error) {
	kt, err := k8sProvider(k.MqlRuntime.Connection)
	if err != nil {
		return nil, err
	}

	return convert.JsonToDict(kt.ServerVersion())
}

// apiServerTls returns the network.tls resource of the API server endpoint
// the connection talks to. The network provider makes its own TLS
// connections to the endpoint, so the API server must be reachable directly
// from the scanner. Null for connections without a live API server and for
// an API server reached over plain http.
func (k *mqlK8s) apiServerTls() (plugin.Resource, error) {
	kt, err := k8sProvider(k.MqlRuntime.Connection)
	if err != nil {
		return nil, err
	}
	conn, ok := kt.(shared.APIServerConnection)
	if !ok {
		k.ApiServerTls.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	endpoint, ok := conn.APIServerEndpoint()
	if !ok {
		k.ApiServerTls.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	socket, err := k.MqlRuntime.CreateSharedResource("socket", map[string]*llx.RawData{
		"protocol": llx.StringData("tcp"),
		"port":     llx.IntData(endpoint.Port),
		"address":  llx.StringData(endpoint.Host),
	})
	if err != nil {
		return nil, err
	}
	return k.MqlRuntime.CreateSharedResource("tls", map[string]*llx.RawData{
		"socket":     llx.ResourceData(socket, "socket"),
		"domainName": llx.StringData(endpoint.ServerName),
	})
}
