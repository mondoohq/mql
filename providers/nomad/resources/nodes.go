// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"sort"

	"github.com/hashicorp/nomad/api"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/nomad/connection"
	"go.mondoo.com/mql/types"
)

type mqlNomadNodeInternal struct {
	detail       once[*nodeDetail]
	nodePoolName string
}

// nodeDetail is what the provider keeps of the full node document, which
// also carries the resources, events and driver attributes of the node.
type nodeDetail struct {
	tlsEnabled  bool
	hostVolumes []any
	attributes  map[string]any
	meta        map[string]any
}

func decodeNodeDetail(n *api.Node) *nodeDetail {
	names := make([]string, 0, len(n.HostVolumes))
	for name := range n.HostVolumes {
		names = append(names, name)
	}
	sort.Strings(names)
	volumes := make([]any, 0, len(names))
	for _, name := range names {
		v := n.HostVolumes[name]
		if v == nil {
			continue
		}
		volumes = append(volumes, map[string]any{
			"name":     name,
			"path":     v.Path,
			"readOnly": v.ReadOnly,
		})
	}
	return &nodeDetail{
		tlsEnabled:  n.TLSEnabled,
		hostVolumes: volumes,
		attributes:  stringMap(n.Attributes),
		meta:        stringMap(n.Meta),
	}
}

func (r *mqlNomadNode) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlNomad) nodes() ([]any, error) {
	nodes, err := paginate(api.QueryOptions{}, nomadClient(r.MqlRuntime).Nodes().List)
	if err != nil {
		return nil, connection.Classify(err)
	}
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].Name < nodes[j].Name })
	res := make([]any, 0, len(nodes))
	for _, n := range nodes {
		if n == nil {
			continue
		}
		drivers, detected := DecodeDrivers(n.Drivers)
		obj, err := CreateResource(r.MqlRuntime, "nomad.node", map[string]*llx.RawData{
			"id":                    llx.StringData(n.ID),
			"name":                  llx.StringData(n.Name),
			"address":               llx.StringData(n.Address),
			"datacenter":            llx.StringData(n.Datacenter),
			"nodeClass":             llx.StringData(n.NodeClass),
			"version":               llx.StringData(n.Version),
			"status":                llx.StringData(n.Status),
			"statusDescription":     llx.StringData(n.StatusDescription),
			"schedulingEligibility": llx.StringData(n.SchedulingEligibility),
			"drain":                 llx.BoolData(n.Drain),
			"drivers":               llx.ArrayData(drivers, types.Dict),
			"detectedDrivers":       llx.ArrayData(stringList(detected), types.String),
		})
		if err != nil {
			return nil, err
		}
		node := obj.(*mqlNomadNode)
		node.nodePoolName = n.NodePool
		res = append(res, node)
	}
	return res, nil
}

// DecodeDrivers turns the driver map of a node into a list sorted by name,
// and the names of the drivers the node detected. A driver that is disabled
// in the client configuration is not fingerprinted, so it is either missing
// or reported as not detected.
func DecodeDrivers(drivers map[string]*api.DriverInfo) ([]any, []string) {
	names := make([]string, 0, len(drivers))
	for name := range drivers {
		names = append(names, name)
	}
	sort.Strings(names)
	list := make([]any, 0, len(names))
	detected := []string{}
	for _, name := range names {
		d := drivers[name]
		if d == nil {
			continue
		}
		list = append(list, map[string]any{
			"name":              name,
			"detected":          d.Detected,
			"healthy":           d.Healthy,
			"healthDescription": d.HealthDescription,
		})
		if d.Detected {
			detected = append(detected, name)
		}
	}
	return list, detected
}

func (r *mqlNomadNode) fetchDetail() (*nodeDetail, error) {
	return r.detail.get(func() (*nodeDetail, error) {
		n, _, err := nomadClient(r.MqlRuntime).Nodes().Info(r.Id.Data, nil)
		if err != nil {
			return nil, connection.Classify(err)
		}
		if n == nil {
			return nil, fmt.Errorf("nomad.node %q returned no data", r.Id.Data)
		}
		return decodeNodeDetail(n), nil
	})
}

func (r *mqlNomadNode) nodePool() (*mqlNomadNodePool, error) {
	pool, err := findNodePool(r.MqlRuntime, r.nodePoolName)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		r.NodePool.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return pool, nil
}

func (r *mqlNomadNode) tlsEnabled() (bool, error) {
	n, err := r.fetchDetail()
	if err != nil {
		return false, err
	}
	return n.tlsEnabled, nil
}

func (r *mqlNomadNode) hostVolumes() ([]any, error) {
	n, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return n.hostVolumes, nil
}

func (r *mqlNomadNode) attributes() (map[string]any, error) {
	n, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return n.attributes, nil
}

func (r *mqlNomadNode) meta() (map[string]any, error) {
	n, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return n.meta, nil
}
