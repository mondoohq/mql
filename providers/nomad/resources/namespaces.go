// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"sort"

	"github.com/hashicorp/nomad/api"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/nomad/connection"
	"go.mondoo.com/mql/types"
)

// ---- namespaces ----

type mqlNomadNamespaceInternal struct {
	defaultPool string
}

func (r *mqlNomadNamespace) id() (string, error) {
	return r.Name.Data, nil
}

func (r *mqlNomad) namespaces() ([]any, error) {
	namespaces, _, err := nomadClient(r.MqlRuntime).Namespaces().List(nil)
	if err != nil {
		return nil, connection.Classify(err)
	}
	sort.Slice(namespaces, func(i, j int) bool { return namespaces[i].Name < namespaces[j].Name })
	res := make([]any, 0, len(namespaces))
	for _, ns := range namespaces {
		if ns == nil {
			continue
		}
		obj, err := CreateResource(r.MqlRuntime, "nomad.namespace", namespaceArgs(ns))
		if err != nil {
			return nil, err
		}
		mqlNs := obj.(*mqlNomadNamespace)
		if ns.NodePoolConfiguration != nil {
			mqlNs.defaultPool = ns.NodePoolConfiguration.Default
		}
		res = append(res, mqlNs)
	}
	return res, nil
}

func namespaceArgs(ns *api.Namespace) map[string]*llx.RawData {
	caps := ns.Capabilities
	if caps == nil {
		caps = &api.NamespaceCapabilities{}
	}
	pools := ns.NodePoolConfiguration
	if pools == nil {
		pools = &api.NamespaceNodePoolConfiguration{}
	}
	return map[string]*llx.RawData{
		"name":                 llx.StringData(ns.Name),
		"description":          llx.StringData(ns.Description),
		"quota":                llx.StringData(ns.Quota),
		"meta":                 llx.MapData(stringMap(ns.Meta), types.String),
		"enabledTaskDrivers":   llx.ArrayData(stringList(caps.EnabledTaskDrivers), types.String),
		"disabledTaskDrivers":  llx.ArrayData(stringList(caps.DisabledTaskDrivers), types.String),
		"enabledNetworkModes":  llx.ArrayData(stringList(caps.EnabledNetworkModes), types.String),
		"disabledNetworkModes": llx.ArrayData(stringList(caps.DisabledNetworkModes), types.String),
		"allowedNodePools":     llx.ArrayData(stringList(pools.Allowed), types.String),
		"deniedNodePools":      llx.ArrayData(stringList(pools.Denied), types.String),
		"createIndex":          llx.IntData(int64(ns.CreateIndex)),
		"modifyIndex":          llx.IntData(int64(ns.ModifyIndex)),
	}
}

func (r *mqlNomadNamespace) defaultNodePool() (*mqlNomadNodePool, error) {
	pool, err := findNodePool(r.MqlRuntime, r.defaultPool)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		r.DefaultNodePool.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return pool, nil
}

func (r *mqlNomadNamespace) jobs() ([]any, error) {
	root, err := rootNomad(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := root.GetJobs()
	if list.Error != nil {
		return nil, list.Error
	}
	res := []any{}
	for _, j := range list.Data {
		if j.(*mqlNomadJob).namespaceName == r.Name.Data {
			res = append(res, j)
		}
	}
	return res, nil
}

func findNamespace(runtime *plugin.Runtime, name string) (*mqlNomadNamespace, error) {
	if name == "" {
		return nil, nil
	}
	root, err := rootNomad(runtime)
	if err != nil {
		return nil, err
	}
	byName, err := root.namespacesByName.get(func() (map[string]*mqlNomadNamespace, error) {
		return indexList(root.GetNamespaces(), func(ns *mqlNomadNamespace) string { return ns.Name.Data })
	})
	if err != nil {
		return nil, err
	}
	return byName[name], nil
}

// ---- node pools ----

func (r *mqlNomadNodePool) id() (string, error) {
	return r.Name.Data, nil
}

func (r *mqlNomad) nodePools() ([]any, error) {
	pools, err := paginate(api.QueryOptions{}, nomadClient(r.MqlRuntime).NodePools().List)
	if err != nil {
		return nil, connection.Classify(err)
	}
	sort.Slice(pools, func(i, j int) bool { return pools[i].Name < pools[j].Name })
	res := make([]any, 0, len(pools))
	for _, p := range pools {
		if p == nil {
			continue
		}
		obj, err := CreateResource(r.MqlRuntime, "nomad.nodePool", nodePoolArgs(p))
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func nodePoolArgs(p *api.NodePool) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"name":                          llx.StringData(p.Name),
		"description":                   llx.StringData(p.Description),
		"meta":                          llx.MapData(stringMap(p.Meta), types.String),
		"schedulerAlgorithm":            llx.StringData(""),
		"memoryOversubscriptionEnabled": llx.NilData,
		"createIndex":                   llx.IntData(int64(p.CreateIndex)),
		"modifyIndex":                   llx.IntData(int64(p.ModifyIndex)),
	}
	if sc := p.SchedulerConfiguration; sc != nil {
		args["schedulerAlgorithm"] = llx.StringData(string(sc.SchedulerAlgorithm))
		args["memoryOversubscriptionEnabled"] = llx.BoolDataPtr(sc.MemoryOversubscriptionEnabled)
	}
	return args
}

func (r *mqlNomadNodePool) nodes() ([]any, error) {
	root, err := rootNomad(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := root.GetNodes()
	if list.Error != nil {
		return nil, list.Error
	}
	res := []any{}
	for _, n := range list.Data {
		// The built-in pool "all" holds every node.
		if r.Name.Data == "all" || n.(*mqlNomadNode).nodePoolName == r.Name.Data {
			res = append(res, n)
		}
	}
	return res, nil
}

func findNodePool(runtime *plugin.Runtime, name string) (*mqlNomadNodePool, error) {
	if name == "" {
		return nil, nil
	}
	root, err := rootNomad(runtime)
	if err != nil {
		return nil, err
	}
	byName, err := root.nodePoolsByName.get(func() (map[string]*mqlNomadNodePool, error) {
		return indexList(root.GetNodePools(), func(p *mqlNomadNodePool) string { return p.Name.Data })
	})
	if err != nil {
		return nil, err
	}
	return byName[name], nil
}

// jobs reads the node pool of each job from its detail, since the job list
// does not carry it. The details are read concurrently, once per connection.
// The built-in pool "all" holds every node, but jobs name a pool of their own.
func (r *mqlNomadNodePool) jobs() ([]any, error) {
	root, err := rootNomad(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	byPool, err := root.jobsByPool.get(func() (map[string][]any, error) {
		list := root.GetJobs()
		if list.Error != nil {
			return nil, list.Error
		}
		if err := prefetchJobDetails(r.MqlRuntime, "", true); err != nil {
			return nil, err
		}
		m := map[string][]any{}
		for _, item := range list.Data {
			job := item.(*mqlNomadJob)
			d, err := job.fetchDetail()
			if connection.IsNotFound(err) {
				// The job was purged after the list was read.
				log.Debug().Str("job", job.__id).Msg("nomad> job not found, left out of the node pool")
				continue
			}
			if err != nil {
				return nil, err
			}
			m[d.nodePool] = append(m[d.nodePool], job)
		}
		return m, nil
	})
	if err != nil {
		return nil, err
	}
	return nonNil(byPool[r.Name.Data]), nil
}

// ---- sentinel policies ----

type mqlNomadSentinelPolicyInternal struct {
	detail once[*api.SentinelPolicy]
}

func (r *mqlNomadSentinelPolicy) id() (string, error) {
	return r.Name.Data, nil
}

func (r *mqlNomad) sentinelPolicies() ([]any, error) {
	policies, _, err := nomadClient(r.MqlRuntime).SentinelPolicies().List(nil)
	if err != nil {
		return nil, connection.Classify(err, llx.WithPermissions("management"))
	}
	sort.Slice(policies, func(i, j int) bool { return policies[i].Name < policies[j].Name })
	res := make([]any, 0, len(policies))
	for _, p := range policies {
		if p == nil {
			continue
		}
		obj, err := CreateResource(r.MqlRuntime, "nomad.sentinelPolicy", map[string]*llx.RawData{
			"name":             llx.StringData(p.Name),
			"description":      llx.StringData(p.Description),
			"scope":            llx.StringData(p.Scope),
			"enforcementLevel": llx.StringData(p.EnforcementLevel),
			"createIndex":      llx.IntData(int64(p.CreateIndex)),
			"modifyIndex":      llx.IntData(int64(p.ModifyIndex)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (r *mqlNomadSentinelPolicy) policy() (string, error) {
	p, err := r.detail.get(func() (*api.SentinelPolicy, error) {
		p, _, err := nomadClient(r.MqlRuntime).SentinelPolicies().Info(r.Name.Data, nil)
		if err != nil {
			return nil, connection.Classify(err, llx.WithPermissions("management"))
		}
		return p, nil
	})
	if err != nil {
		return "", err
	}
	return p.Policy, nil
}

func initNomadNamespace(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, ok := stringArg(args, "name")
	if !ok {
		return nil, nil, errors.New("nomad.namespace requires a name")
	}
	ns, err := findNamespace(runtime, name)
	if err != nil {
		return nil, nil, err
	}
	if ns == nil {
		return nil, nil, fmt.Errorf("nomad.namespace with name %q not found", name)
	}
	return nil, ns, nil
}

func initNomadNodePool(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, ok := stringArg(args, "name")
	if !ok {
		return nil, nil, errors.New("nomad.nodePool requires a name")
	}
	pool, err := findNodePool(runtime, name)
	if err != nil {
		return nil, nil, err
	}
	if pool == nil {
		return nil, nil, fmt.Errorf("nomad.nodePool with name %q not found", name)
	}
	return nil, pool, nil
}
