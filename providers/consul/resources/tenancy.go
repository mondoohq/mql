// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	consulapi "github.com/hashicorp/consul/api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
)

// errEnterpriseOnly is the cause attached to a namespace or partition list on
// a Community Edition agent, which serves neither endpoint.
var errEnterpriseOnly = errors.New("the Consul agent serves no such endpoint; namespaces and admin partitions are Consul Enterprise features")

// namespaceWildcard asks a Consul Enterprise list endpoint for the objects of
// every namespace in the partition the call is scoped to.
const namespaceWildcard = "*"

// consulScope is one admin partition the provider lists objects in. A
// Community Edition agent has exactly one scope, with no partition, and every
// call in it goes out without tenancy options, because such an agent has no
// notion of either.
type consulScope struct {
	enterprise bool
	partition  string
}

// queryOptions builds the options of a list call in this scope. Without them a
// Consul Enterprise agent answers for the default namespace of the token's own
// partition only, so every other tenant would be missing from the list.
// wildcardNamespace asks for every namespace of the partition, which the ACL,
// intention and configuration entry list endpoints accept; the catalog does
// not, and is asked per namespace instead.
func (s consulScope) queryOptions(wildcardNamespace bool) *consulapi.QueryOptions {
	if !s.enterprise {
		return nil
	}
	q := &consulapi.QueryOptions{Partition: s.partition}
	if wildcardNamespace {
		q.Namespace = namespaceWildcard
	}
	return q
}

// namespaceOptions builds the options of a call scoped to one namespace of this
// partition.
func (s consulScope) namespaceOptions(namespace string) *consulapi.QueryOptions {
	if !s.enterprise {
		return nil
	}
	return &consulapi.QueryOptions{Partition: s.partition, Namespace: namespace}
}

// namespaceScope is one namespace of one partition, the unit the catalog's
// service listing is scoped to.
type namespaceScope struct {
	consulScope
	namespace string
}

// partitionScopesFor turns the admin partition names into list scopes. A
// Community Edition agent gets the single unscoped scope.
func partitionScopesFor(enterprise bool, partitions []string) []consulScope {
	if !enterprise {
		return []consulScope{{}}
	}
	res := make([]consulScope, 0, len(partitions))
	for _, name := range partitions {
		res = append(res, consulScope{enterprise: true, partition: name})
	}
	return res
}

// consulTenancyCache holds the admin partition and namespace lists on the root
// resource. Every Enterprise list call is scoped by them, so they are read once
// however many lists need them.
type consulTenancyCache struct {
	partitionOnce   loadOnce
	partitionList   []any
	partitionNames  []string
	partitionByName map[string]*mqlConsulAdminPartition
	partitionErr    error
	// partitionsMissing records an Enterprise agent older than Consul 1.11,
	// which has namespaces but no admin partitions endpoint.
	partitionsMissing bool

	namespaceOnce   loadOnce
	namespaceList   []any
	namespaceScopes []namespaceScope
	// namespacesByPartition lists the namespaces of each partition under the
	// partition name, with the empty partition read as "default".
	namespacesByPartition map[string][]any
	namespaceErr          error
}

// mqlConsulNamespaceInternal carries the default grant links of a namespace.
type mqlConsulNamespaceInternal struct {
	cachedPolicyLinks []*consulapi.ACLLink
	cachedRoleLinks   []*consulapi.ACLLink
}

// aclLinkPointers turns the value links a namespace carries into the pointer
// form the policy and role resolvers take.
func aclLinkPointers(links []consulapi.ACLLink) []*consulapi.ACLLink {
	res := make([]*consulapi.ACLLink, 0, len(links))
	for i := range links {
		res = append(res, &links[i])
	}
	return res
}

// partitionScopes lists the admin partitions every list call has to cover.
// On Enterprise a failure to list them is returned rather than narrowed to the
// token's own partition, because a list missing whole tenants would pass every
// check written against it.
func (r *mqlConsul) partitionScopes() ([]consulScope, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return nil, err
	}
	if !self.isEnterprise() {
		return partitionScopesFor(false, nil), nil
	}
	_, names, err := r.fetchAdminPartitions()
	if r.tenancy.partitionsMissing {
		// One unnamed partition, still asked for every namespace.
		return []consulScope{{enterprise: true}}, nil
	}
	if err != nil {
		return nil, err
	}
	return partitionScopesFor(true, names), nil
}

// partitionScopes reads the list scopes through the root resource.
func partitionScopes(runtime *plugin.Runtime) ([]consulScope, error) {
	root, err := consulRoot(runtime)
	if err != nil {
		return nil, err
	}
	return root.partitionScopes()
}

// namespaceScopesOf lists every namespace of every partition. A Community
// Edition agent gets the single unscoped scope without a call.
func (r *mqlConsul) namespaceScopesOf() ([]namespaceScope, error) {
	self, err := r.fetchSelf()
	if err != nil {
		return nil, err
	}
	if !self.isEnterprise() {
		return []namespaceScope{{}}, nil
	}
	_, scopes, err := r.fetchNamespaces()
	return scopes, err
}

func (r *mqlConsul) namespaces() ([]any, error) {
	list, _, err := r.fetchNamespaces()
	return list, err
}

// fetchNamespaces reads the namespaces of every admin partition once.
func (r *mqlConsul) fetchNamespaces() ([]any, []namespaceScope, error) {
	if err := r.tenancy.namespaceOnce.Do(func() {
		r.tenancy.namespaceList = []any{}
		r.tenancy.namespaceScopes = []namespaceScope{}
		r.tenancy.namespacesByPartition = map[string][]any{}

		client, err := consulClient(r.MqlRuntime)
		if err != nil {
			r.tenancy.namespaceErr = err
			return
		}
		scopes, err := r.partitionScopes()
		if err != nil {
			r.tenancy.namespaceErr = err
			return
		}

		for _, scope := range scopes {
			namespaces, meta, err := client.Namespaces().List(scope.queryOptions(false))
			if err != nil {
				if isNotFound(err) {
					r.tenancy.namespaceErr = llx.NotApplicable(errEnterpriseOnly)
					return
				}
				r.tenancy.namespaceErr = classifyError(err, "operator:read")
				return
			}
			if err := errResultsFiltered(meta, "namespaces", "operator:read"); err != nil {
				r.tenancy.namespaceErr = err
				return
			}

			for _, ns := range namespaces {
				if ns == nil {
					continue
				}
				namespace, err := r.newNamespace(ns)
				if err != nil {
					r.tenancy.namespaceErr = err
					return
				}
				r.tenancy.namespaceList = append(r.tenancy.namespaceList, namespace)
				partition := normalizePartition(ns.Partition)
				r.tenancy.namespacesByPartition[partition] = append(r.tenancy.namespacesByPartition[partition], namespace)
				r.tenancy.namespaceScopes = append(r.tenancy.namespaceScopes, namespaceScope{
					consulScope: scope,
					namespace:   ns.Name,
				})
			}
		}
	}, &r.tenancy.namespaceErr); err != nil {
		return nil, nil, err
	}
	return r.tenancy.namespaceList, r.tenancy.namespaceScopes, nil
}

// namespaceID builds the cache key of a namespace. Names repeat across
// partitions.
func namespaceID(partition, name string) string {
	return url.PathEscape(partition) + "/" + url.PathEscape(name)
}

func (r *mqlConsul) newNamespace(ns *consulapi.Namespace) (*mqlConsulNamespace, error) {
	res, err := CreateResource(r.MqlRuntime, "consul.namespace", map[string]*llx.RawData{
		"__id":        llx.StringData(namespaceID(ns.Partition, ns.Name)),
		"name":        llx.StringData(ns.Name),
		"description": llx.StringData(ns.Description),
		"partition":   llx.StringData(ns.Partition),
		"meta":        llx.MapData(convert.MapToInterfaceMap(ns.Meta), types.String),
		"deletedAt":   llx.TimeDataPtr(ns.DeletedAt),
	})
	if err != nil {
		return nil, err
	}
	namespace := res.(*mqlConsulNamespace)
	if ns.ACLs != nil {
		namespace.cachedPolicyLinks = aclLinkPointers(ns.ACLs.PolicyDefaults)
		namespace.cachedRoleLinks = aclLinkPointers(ns.ACLs.RoleDefaults)
	}
	return namespace, nil
}

func initConsulNamespace(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, ok := stringArg(args, "name")
	if !ok {
		return nil, nil, errors.New("consul.namespace requires a name")
	}
	partition, hasPartition := stringArg(args, "partition")

	root, err := consulRoot(runtime)
	if err != nil {
		return nil, nil, err
	}
	list, _, err := root.fetchNamespaces()
	if err != nil {
		return nil, nil, err
	}
	var match []*mqlConsulNamespace
	for _, item := range list {
		ns := item.(*mqlConsulNamespace)
		if ns.Name.Data == name && (!hasPartition || ns.Partition.Data == partition) {
			match = append(match, ns)
		}
	}
	switch len(match) {
	case 0:
		return nil, nil, fmt.Errorf("consul.namespace with name %q not found", name)
	case 1:
		return nil, match[0], nil
	default:
		return nil, nil, fmt.Errorf("consul.namespace with name %q exists in several admin partitions, pass partition to pick one", name)
	}
}

// aclSystem returns the ACL resource, which holds the policy and role
// inventories the namespace defaults resolve against. It is a singleton cached
// by the runtime, so its inventories are shared with every other caller.
func (r *mqlConsulNamespace) aclSystem() (*mqlConsulAcl, error) {
	return consulAclSystem(r.MqlRuntime)
}

func (r *mqlConsulNamespace) policyDefaults() ([]any, error) {
	if len(r.cachedPolicyLinks) == 0 {
		return []any{}, nil
	}
	system, err := r.aclSystem()
	if err != nil {
		return nil, err
	}
	return resolvePolicyLinks(system, aclScopeKey{partition: r.Partition.Data, namespace: r.Name.Data}, r.cachedPolicyLinks)
}

func (r *mqlConsulNamespace) roleDefaults() ([]any, error) {
	if len(r.cachedRoleLinks) == 0 {
		return []any{}, nil
	}
	system, err := r.aclSystem()
	if err != nil {
		return nil, err
	}
	return resolveRoleLinks(system, aclScopeKey{partition: r.Partition.Data, namespace: r.Name.Data}, r.cachedRoleLinks)
}

func (r *mqlConsulNamespace) adminPartition() (*mqlConsulAdminPartition, error) {
	root, err := consulRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if _, _, err := root.fetchAdminPartitions(); err != nil {
		if root.tenancy.partitionsMissing {
			// An Enterprise agent before 1.11 has namespaces but no admin
			// partitions to link them to.
			r.AdminPartition.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	p, ok := root.tenancy.partitionByName[normalizePartition(r.Partition.Data)]
	if !ok {
		// The partition was deleted between the two reads.
		r.AdminPartition.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p, nil
}

func (r *mqlConsulAdminPartition) namespaces() ([]any, error) {
	root, err := consulRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if _, _, err := root.fetchNamespaces(); err != nil {
		return nil, err
	}
	inPartition := root.tenancy.namespacesByPartition[normalizePartition(r.Name.Data)]
	res := make([]any, len(inPartition))
	copy(res, inPartition)
	return res, nil
}

func (r *mqlConsul) adminPartitions() ([]any, error) {
	list, _, err := r.fetchAdminPartitions()
	return list, err
}

// fetchAdminPartitions reads the admin partitions once. On a Community Edition
// agent the endpoint does not exist and the answer is not applicable.
func (r *mqlConsul) fetchAdminPartitions() ([]any, []string, error) {
	if err := r.tenancy.partitionOnce.Do(func() {
		r.tenancy.partitionList = []any{}
		r.tenancy.partitionNames = []string{}
		r.tenancy.partitionByName = map[string]*mqlConsulAdminPartition{}

		client, err := consulClient(r.MqlRuntime)
		if err != nil {
			r.tenancy.partitionErr = err
			return
		}

		partitions, meta, err := client.Partitions().List(context.Background(), nil)
		if err != nil {
			if isNotFound(err) {
				r.tenancy.partitionsMissing = true
				r.tenancy.partitionErr = llx.NotApplicable(errEnterpriseOnly)
				return
			}
			r.tenancy.partitionErr = classifyError(err, "operator:read")
			return
		}
		if err := errResultsFiltered(meta, "admin partitions", "operator:read"); err != nil {
			r.tenancy.partitionErr = err
			return
		}

		for _, p := range partitions {
			if p == nil {
				continue
			}
			mqlPartition, err := CreateResource(r.MqlRuntime, "consul.adminPartition", map[string]*llx.RawData{
				"__id":           llx.StringData(p.Name),
				"name":           llx.StringData(p.Name),
				"description":    llx.StringData(p.Description),
				"gossipDisabled": llx.BoolData(p.DisableGossip),
				"deletedAt":      llx.TimeDataPtr(p.DeletedAt),
			})
			if err != nil {
				r.tenancy.partitionErr = err
				return
			}
			r.tenancy.partitionList = append(r.tenancy.partitionList, mqlPartition)
			r.tenancy.partitionNames = append(r.tenancy.partitionNames, p.Name)
			r.tenancy.partitionByName[normalizePartition(p.Name)] = mqlPartition.(*mqlConsulAdminPartition)
		}
	}, &r.tenancy.partitionErr); err != nil {
		return nil, nil, err
	}
	return r.tenancy.partitionList, r.tenancy.partitionNames, nil
}

func initConsulAdminPartition(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, ok := stringArg(args, "name")
	if !ok {
		return nil, nil, errors.New("consul.adminPartition requires a name")
	}
	root, err := consulRoot(runtime)
	if err != nil {
		return nil, nil, err
	}
	if _, _, err := root.fetchAdminPartitions(); err != nil {
		return nil, nil, err
	}
	if p, ok := root.tenancy.partitionByName[normalizePartition(name)]; ok {
		return nil, p, nil
	}
	return nil, nil, fmt.Errorf("consul.adminPartition with name %q not found", name)
}

// stringArg reads a non-empty string init argument.
func stringArg(args map[string]*llx.RawData, key string) (string, bool) {
	raw, ok := args[key]
	if !ok || raw == nil {
		return "", false
	}
	value, ok := raw.Value.(string)
	if !ok || value == "" {
		return "", false
	}
	return value, true
}
