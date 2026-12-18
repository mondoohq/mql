// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"

	consulapi "github.com/hashicorp/consul/api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
)

// consulCatalogCache holds the catalog lists on the root resource, so nodes and
// service instances resolve their links to each other without a call per link.
type consulCatalogCache struct {
	nodeOnce  loadOnce
	nodeList  []any
	nodeByKey map[string]*mqlConsulNode
	nodeErr   error
	svcOnce   loadOnce
	svcList   []any
	svcErr    error
	// svcByNode lists the instances of each node under its node key, and
	// svcByID holds every instance under its cache key, so a node's services
	// and a proxy's destination are map reads rather than walks of the list.
	svcByNode map[string][]any
	svcByID   map[string]*mqlConsulService
}

// serviceFetchWorkers bounds how many per-name catalog reads run at once. The
// catalog has no call returning every instance of every service, so a
// datacenter with many service names costs one read each; running a few side
// by side keeps a large catalog from taking minutes without flooding the
// agent.
const serviceFetchWorkers = 8

// mqlConsulNodeInternal links a node back to the root resource holding the
// catalog cache.
type mqlConsulNodeInternal struct {
	cachedRoot *mqlConsul
}

// mqlConsulServiceInternal carries the node the instance was listed on and,
// for a sidecar proxy, the cache key of the instance it fronts.
type mqlConsulServiceInternal struct {
	cachedRoot             *mqlConsul
	cachedNode             string
	cachedProxyDestination string
}

// nodeKey identifies a node within the datacenter. Node names are unique per
// admin partition, and an imported node is also scoped by its peer.
func nodeKey(partition, peer, name string) string {
	return strings.Join([]string{url.PathEscape(partition), url.PathEscape(peer), url.PathEscape(name)}, "/")
}

// serviceInstanceID identifies a service instance. A service ID is unique only
// on its node, and the same node and ID may repeat across namespaces and
// partitions, so all of them are part of the key.
func serviceInstanceID(svc *consulapi.CatalogService) string {
	return serviceInstanceKey(svc.Partition, svc.Namespace, svc.Node, svc.ServiceID)
}

func serviceInstanceKey(partition, namespace, node, serviceID string) string {
	return strings.Join([]string{
		url.PathEscape(partition),
		url.PathEscape(namespace),
		url.PathEscape(node),
		url.PathEscape(serviceID),
	}, "/")
}

// staleOptions allows any server to answer a catalog read, not only the
// leader. A scan reads the catalog for audit rather than for coordination, so
// a few milliseconds of replication lag do not matter, and spreading the reads
// keeps them off the leader.
func staleOptions(opts *consulapi.QueryOptions) *consulapi.QueryOptions {
	if opts == nil {
		opts = &consulapi.QueryOptions{}
	}
	opts.AllowStale = true
	return opts
}

// fetchOrdered calls fetch for every key with at most workers calls in flight
// and returns the results in the order of keys, so the result does not depend
// on which call finished first. The first failure, in key order, is returned
// and the calls not yet started are skipped.
func fetchOrdered[T any](keys []string, workers int, fetch func(string) (T, error)) ([]T, error) {
	results := make([]T, len(keys))
	errs := make([]error, len(keys))
	if workers < 1 {
		workers = 1
	}

	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		failed bool
	)
	sem := make(chan struct{}, workers)
	for i, key := range keys {
		mu.Lock()
		stop := failed
		mu.Unlock()
		if stop {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(i int, key string) {
			defer func() {
				<-sem
				wg.Done()
			}()
			res, err := fetch(key)
			if err != nil {
				mu.Lock()
				failed = true
				mu.Unlock()
				errs[i] = err
				return
			}
			results[i] = res
		}(i, key)
	}
	wg.Wait()

	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return results, nil
}

func (r *mqlConsul) nodes() ([]any, error) {
	list, _, err := r.fetchNodes()
	return list, err
}

func (r *mqlConsul) fetchNodes() ([]any, map[string]*mqlConsulNode, error) {
	if err := r.catalog.nodeOnce.Do(func() {
		r.catalog.nodeList = []any{}
		r.catalog.nodeByKey = map[string]*mqlConsulNode{}

		client, err := consulClient(r.MqlRuntime)
		if err != nil {
			r.catalog.nodeErr = err
			return
		}
		scopes, err := r.partitionScopes()
		if err != nil {
			r.catalog.nodeErr = err
			return
		}

		var nodes []*consulapi.Node
		for _, scope := range scopes {
			// Nodes belong to a partition, not to a namespace, so the call is
			// scoped by partition alone.
			scoped, meta, err := client.Catalog().Nodes(scope.queryOptions(false))
			if err != nil {
				r.catalog.nodeErr = classifyError(err, "node:read")
				return
			}
			if err := errResultsFiltered(meta, "catalog nodes", "node:read"); err != nil {
				r.catalog.nodeErr = err
				return
			}
			nodes = append(nodes, scoped...)
		}

		for _, node := range nodes {
			if node == nil {
				continue
			}
			key := nodeKey(node.Partition, node.PeerName, node.Node)
			res, err := CreateResource(r.MqlRuntime, "consul.node", map[string]*llx.RawData{
				"__id":            llx.StringData(key),
				"id":              llx.StringData(node.ID),
				"name":            llx.StringData(node.Node),
				"address":         llx.StringData(node.Address),
				"datacenter":      llx.StringData(node.Datacenter),
				"partition":       llx.StringData(node.Partition),
				"taggedAddresses": llx.MapData(convert.MapToInterfaceMap(node.TaggedAddresses), types.String),
				"meta":            llx.MapData(convert.MapToInterfaceMap(node.Meta), types.String),
			})
			if err != nil {
				r.catalog.nodeErr = err
				return
			}
			mqlNode := res.(*mqlConsulNode)
			mqlNode.cachedRoot = r
			r.catalog.nodeList = append(r.catalog.nodeList, mqlNode)
			r.catalog.nodeByKey[key] = mqlNode
		}
	}, &r.catalog.nodeErr); err != nil {
		return nil, nil, err
	}
	return r.catalog.nodeList, r.catalog.nodeByKey, nil
}

func (r *mqlConsul) services() ([]any, error) {
	return r.fetchServices()
}

// fetchServices reads every service instance. The catalog lists service names
// in one call and the instances of each name in another, so this costs one call
// per service name; up to serviceFetchWorkers of those run at once. The names
// are walked in sorted order to keep the result stable between scans.
func (r *mqlConsul) fetchServices() ([]any, error) {
	if err := r.catalog.svcOnce.Do(func() {
		r.catalog.svcList = []any{}
		r.catalog.svcByNode = map[string][]any{}
		r.catalog.svcByID = map[string]*mqlConsulService{}

		client, err := consulClient(r.MqlRuntime)
		if err != nil {
			r.catalog.svcErr = err
			return
		}
		// The catalog's service listing takes no namespace wildcard and
		// returns bare names, so on Enterprise it is asked once per namespace.
		scopes, err := r.namespaceScopesOf()
		if err != nil {
			r.catalog.svcErr = err
			return
		}

		for _, scope := range scopes {
			names, meta, err := client.Catalog().Services(staleOptions(scope.namespaceOptions(scope.namespace)))
			if err != nil {
				r.catalog.svcErr = classifyError(err, "service:read")
				return
			}
			if err := errResultsFiltered(meta, "catalog services", "service:read"); err != nil {
				r.catalog.svcErr = err
				return
			}

			sorted := make([]string, 0, len(names))
			for name := range names {
				sorted = append(sorted, name)
			}
			sort.Strings(sorted)

			perName, err := fetchOrdered(sorted, serviceFetchWorkers, func(name string) ([]*consulapi.CatalogService, error) {
				return fetchServiceInstances(client, scope, name)
			})
			if err != nil {
				r.catalog.svcErr = err
				return
			}

			for _, instances := range perName {
				for _, svc := range instances {
					if svc == nil {
						continue
					}
					mqlSvc, err := r.newServiceInstance(svc)
					if err != nil {
						r.catalog.svcErr = err
						return
					}
					r.catalog.svcList = append(r.catalog.svcList, mqlSvc)
					r.catalog.svcByNode[mqlSvc.cachedNode] = append(r.catalog.svcByNode[mqlSvc.cachedNode], mqlSvc)
					r.catalog.svcByID[mqlSvc.__id] = mqlSvc
				}
			}
		}
	}, &r.catalog.svcErr); err != nil {
		return nil, err
	}
	return r.catalog.svcList, nil
}

// fetchServiceInstances reads the instances of one service name in one
// namespace scope.
func fetchServiceInstances(client *consulapi.Client, scope namespaceScope, name string) ([]*consulapi.CatalogService, error) {
	instances, meta, err := client.Catalog().Service(name, "", staleOptions(scope.namespaceOptions(scope.namespace)))
	if err != nil {
		return nil, classifyError(err, "service:read")
	}
	if err := errResultsFiltered(meta, "instances of service "+name, "node:read"); err != nil {
		return nil, err
	}
	return instances, nil
}

func (r *mqlConsul) newServiceInstance(svc *consulapi.CatalogService) (*mqlConsulService, error) {
	proxyDestination := ""
	proxyDestinationKey := ""
	if svc.ServiceProxy != nil {
		proxyDestination = svc.ServiceProxy.DestinationServiceName
		if svc.ServiceProxy.DestinationServiceID != "" {
			// A sidecar fronts an instance on its own node, in its own
			// namespace and partition.
			proxyDestinationKey = serviceInstanceKey(svc.Partition, svc.Namespace, svc.Node, svc.ServiceProxy.DestinationServiceID)
		}
	}
	res, err := CreateResource(r.MqlRuntime, "consul.service", map[string]*llx.RawData{
		"__id":                        llx.StringData(serviceInstanceID(svc)),
		"id":                          llx.StringData(svc.ServiceID),
		"name":                        llx.StringData(svc.ServiceName),
		"address":                     llx.StringData(svc.ServiceAddress),
		"port":                        llx.IntData(int64(svc.ServicePort)),
		"tags":                        llx.ArrayData(convert.SliceAnyToInterface(svc.ServiceTags), types.String),
		"meta":                        llx.MapData(convert.MapToInterfaceMap(svc.ServiceMeta), types.String),
		"tagOverrideEnabled":          llx.BoolData(svc.ServiceEnableTagOverride),
		"namespace":                   llx.StringData(svc.Namespace),
		"partition":                   llx.StringData(svc.Partition),
		"isSidecarProxy":              llx.BoolData(proxyDestination != ""),
		"proxyDestinationServiceName": llx.StringData(proxyDestination),
	})
	if err != nil {
		return nil, err
	}
	mqlSvc := res.(*mqlConsulService)
	mqlSvc.cachedRoot = r
	mqlSvc.cachedNode = nodeKey(svc.Partition, "", svc.Node)
	mqlSvc.cachedProxyDestination = proxyDestinationKey
	return mqlSvc, nil
}

func (r *mqlConsulService) proxyDestination() (*mqlConsulService, error) {
	if r.cachedRoot == nil || r.cachedProxyDestination == "" {
		r.ProxyDestination.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if _, err := r.cachedRoot.fetchServices(); err != nil {
		return nil, err
	}
	dest, ok := r.cachedRoot.catalog.svcByID[r.cachedProxyDestination]
	if !ok {
		// The destination instance was deregistered, or never registered on
		// the proxy's node.
		r.ProxyDestination.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return dest, nil
}

func (r *mqlConsulService) node() (*mqlConsulNode, error) {
	if r.cachedRoot == nil {
		r.Node.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	_, byKey, err := r.cachedRoot.fetchNodes()
	if err != nil {
		return nil, err
	}
	node, ok := byKey[r.cachedNode]
	if !ok {
		// The node was deregistered between the two catalog reads.
		r.Node.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return node, nil
}

func (r *mqlConsulNode) services() ([]any, error) {
	if r.cachedRoot == nil {
		return []any{}, nil
	}
	if _, err := r.cachedRoot.fetchServices(); err != nil {
		return nil, err
	}
	onNode := r.cachedRoot.catalog.svcByNode[r.__id]
	res := make([]any, len(onNode))
	copy(res, onNode)
	return res, nil
}

// agentNodeMatches reports whether a catalog node is the one the agent
// registers itself as. The agent reports no partition outside Enterprise, and an Enterprise agent
// in the default partition may report it as empty while the catalog names it,
// so both sides are compared with the empty partition read as "default".
func agentNodeMatches(node *mqlConsulNode, name, partition string) bool {
	if node.Name.Data != name {
		return false
	}
	return normalizePartition(node.Partition.Data) == normalizePartition(partition)
}

// normalizePartition reads an empty partition as the default one.
func normalizePartition(partition string) string {
	if partition == "" {
		return "default"
	}
	return partition
}

func (r *mqlConsul) agentNode() (*mqlConsulNode, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return nil, err
	}
	list, _, err := r.fetchNodes()
	if err != nil {
		return nil, err
	}
	for _, item := range list {
		node := item.(*mqlConsulNode)
		if agentNodeMatches(node, self.Config.NodeName, self.Config.Partition) {
			return node, nil
		}
	}
	// The agent has not registered itself yet, for example while it joins.
	r.AgentNode.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func initConsulNode(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, ok := stringArg(args, "name")
	if !ok {
		return nil, nil, errors.New("consul.node requires a name")
	}
	root, err := consulRoot(runtime)
	if err != nil {
		return nil, nil, err
	}
	list, _, err := root.fetchNodes()
	if err != nil {
		return nil, nil, err
	}
	var match []*mqlConsulNode
	for _, item := range list {
		node := item.(*mqlConsulNode)
		if node.Name.Data == name {
			match = append(match, node)
		}
	}
	switch len(match) {
	case 0:
		return nil, nil, fmt.Errorf("consul.node with name %q not found", name)
	case 1:
		return nil, match[0], nil
	default:
		return nil, nil, fmt.Errorf("consul.node with name %q exists in several admin partitions", name)
	}
}

func initConsulService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, ok := stringArg(args, "name")
	if !ok {
		return nil, nil, errors.New("consul.service requires a name")
	}
	id, hasID := stringArg(args, "id")

	root, err := consulRoot(runtime)
	if err != nil {
		return nil, nil, err
	}
	candidates, err := root.serviceInstancesNamed(name)
	if err != nil {
		return nil, nil, err
	}
	var match []*mqlConsulService
	for _, svc := range candidates {
		if !hasID || svc.Id.Data == id {
			match = append(match, svc)
		}
	}
	switch len(match) {
	case 0:
		if hasID {
			return nil, nil, fmt.Errorf("consul.service with name %q and id %q not found", name, id)
		}
		return nil, nil, fmt.Errorf("consul.service with name %q not found", name)
	case 1:
		return nil, match[0], nil
	default:
		return nil, nil, fmt.Errorf("consul.service with name %q has %d instances, pass id to pick one", name, len(match))
	}
}

// serviceInstancesNamed returns the instances of one service name. Once the
// whole catalog has been read the cached list answers; before that the name is
// read directly in every namespace scope, which costs one call per namespace
// rather than one per service name in the datacenter. The instances are built
// with the same cache keys as the list, so a later list read returns the same
// resources.
func (r *mqlConsul) serviceInstancesNamed(name string) ([]*mqlConsulService, error) {
	if r.catalog.svcOnce.settled() {
		list, err := r.fetchServices()
		if err != nil {
			return nil, err
		}
		res := []*mqlConsulService{}
		for _, item := range list {
			svc := item.(*mqlConsulService)
			if svc.Name.Data == name {
				res = append(res, svc)
			}
		}
		return res, nil
	}

	client, err := consulClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	scopes, err := r.namespaceScopesOf()
	if err != nil {
		return nil, err
	}
	res := []*mqlConsulService{}
	for _, scope := range scopes {
		instances, err := fetchServiceInstances(client, scope, name)
		if err != nil {
			return nil, err
		}
		for _, svc := range instances {
			if svc == nil {
				continue
			}
			mqlSvc, err := r.newServiceInstance(svc)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlSvc)
		}
	}
	return res, nil
}
