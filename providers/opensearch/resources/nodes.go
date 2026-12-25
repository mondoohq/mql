// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sort"
	"sync"

	"github.com/opensearch-project/opensearch-go/v5/opensearchapi"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// pathNodesInfo lists every node with its base info and the addresses of its
// REST API. The process metric is the smallest section the API returns besides
// the base info, and filter_path keeps only the fields read here, so sections whose SDK types do
// not match what a cluster sends are never decoded.
const pathNodesInfo = "/_nodes/process,http?filter_path=_nodes,nodes.*.name,nodes.*.host,nodes.*.ip,nodes.*.roles,nodes.*.version,nodes.*.http"

// pathNodesIndexingPressure reads the indexing pressure statistics of every
// node.
const pathNodesIndexingPressure = "/_nodes/stats/indexing_pressure?filter_path=_nodes,nodes.*.indexing_pressure"

func (r *mqlOpensearchCluster) nodes() ([]any, error) {
	conn := osConnection(r.MqlRuntime)
	var resp opensearchapi.NodesInfoResp
	if err := conn.Get(pathNodesInfo, &resp); err != nil {
		return nil, refusal(err, permClusterHealth)
	}
	logFailedNodes(resp.NodesRespBase, "info")

	ids := make([]string, 0, len(resp.Nodes))
	for id := range resp.Nodes {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	stats := &nodeIndexingPressure{}
	list := make([]any, 0, len(ids))
	for _, id := range ids {
		args := nodeArgs(id, resp.Nodes[id])
		args["__id"] = llx.StringData(r.__id + "/node/" + id)
		res, err := CreateResource(r.MqlRuntime, "opensearch.node", args)
		if err != nil {
			return nil, err
		}
		res.(*mqlOpensearchNode).cacheStats = stats
		list = append(list, res)
	}
	return list, nil
}

// nodeArgs maps one node of the nodes info response onto resource arguments.
func nodeArgs(id string, n opensearchapi.NodesInfoNode) map[string]*llx.RawData {
	roles := make([]any, 0, len(n.Roles))
	for _, role := range n.Roles {
		roles = append(roles, string(role))
	}
	args := map[string]*llx.RawData{
		"id":                 llx.StringData(id),
		"name":               llx.StringData(n.Name),
		"host":               llx.StringDataPtr(n.Host),
		"ip":                 llx.StringDataPtr(n.IP),
		"roles":              llx.ArrayData(roles, types.String),
		"version":            llx.StringData(n.Version),
		"httpBoundAddresses": llx.NilData,
		"httpPublishAddress": llx.NilData,
	}
	if n.HTTP != nil {
		args["httpBoundAddresses"] = llx.ArrayData(toStringSlice(n.HTTP.BoundAddress), types.String)
		if n.HTTP.PublishAddress != "" {
			args["httpPublishAddress"] = llx.StringData(n.HTTP.PublishAddress)
		}
	}
	return args
}

func logFailedNodes(base opensearchapi.NodesRespBase, api string) {
	if base.Nodes != nil && base.Nodes.Failed > 0 {
		// A node that did not answer is a partial result (ADR 046 §8): keep
		// the nodes that did.
		log.Warn().Int("failed", base.Nodes.Failed).Str("api", api).Msg("opensearch> some nodes did not answer the nodes API")
	}
}

// nodeIndexingPressure reads the indexing pressure of every node once, for
// all the nodes of one listing.
type nodeIndexingPressure struct {
	once sync.Once
	byID map[string]*opensearchapi.NodesStatsIndexingPressureMemory
	err  error
}

func (s *nodeIndexingPressure) get(runtime *plugin.Runtime, nodeID string) (*opensearchapi.NodesStatsIndexingPressureMemory, error) {
	s.once.Do(func() {
		var resp opensearchapi.NodesStatsResp
		if err := osConnection(runtime).Get(pathNodesIndexingPressure, &resp); err != nil {
			s.err = refusal(err, permClusterHealth)
			return
		}
		logFailedNodes(resp.NodesRespBase, "stats")
		s.byID = indexingPressureByNode(resp)
	})
	if s.err != nil {
		return nil, s.err
	}
	return s.byID[nodeID], nil
}

// indexingPressureByNode picks each node's indexing pressure memory section.
// A node without one is left out.
func indexingPressureByNode(resp opensearchapi.NodesStatsResp) map[string]*opensearchapi.NodesStatsIndexingPressureMemory {
	res := make(map[string]*opensearchapi.NodesStatsIndexingPressureMemory, len(resp.Nodes))
	for id, n := range resp.Nodes {
		if n.IndexingPressure != nil && n.IndexingPressure.Memory != nil {
			res[id] = n.IndexingPressure.Memory
		}
	}
	return res
}

// Indexing pressure readers. Each returns nil when the node did not report
// the value.

func pressureLimit(m *opensearchapi.NodesStatsIndexingPressureMemory) *int64 {
	return m.LimitInBytes
}

func pressureCurrent(pick func(*opensearchapi.NodesStatsPressureMemory) *int64) func(*opensearchapi.NodesStatsIndexingPressureMemory) *int64 {
	return func(m *opensearchapi.NodesStatsIndexingPressureMemory) *int64 {
		if m.Current == nil {
			return nil
		}
		return pick(m.Current)
	}
}

func pressureTotal(pick func(*opensearchapi.NodesStatsPressureMemory) *int64) func(*opensearchapi.NodesStatsIndexingPressureMemory) *int64 {
	return func(m *opensearchapi.NodesStatsIndexingPressureMemory) *int64 {
		if m.Total == nil {
			return nil
		}
		return pick(m.Total)
	}
}

// indexingPressureValue reads one indexing pressure value of the node, null
// when the node did not report it.
func (r *mqlOpensearchNode) indexingPressureValue(field *plugin.TValue[int64], read func(*opensearchapi.NodesStatsIndexingPressureMemory) *int64) (int64, error) {
	if r.cacheStats == nil {
		r.cacheStats = &nodeIndexingPressure{}
	}
	m, err := r.cacheStats.get(r.MqlRuntime, r.Id.Data)
	if err != nil {
		return 0, err
	}
	var v *int64
	if m != nil {
		v = read(m)
	}
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *v, nil
}

func (r *mqlOpensearchNode) indexingPressureLimitBytes() (int64, error) {
	return r.indexingPressureValue(&r.IndexingPressureLimitBytes, pressureLimit)
}

func (r *mqlOpensearchNode) indexingPressureCurrentBytes() (int64, error) {
	return r.indexingPressureValue(&r.IndexingPressureCurrentBytes,
		pressureCurrent(func(p *opensearchapi.NodesStatsPressureMemory) *int64 { return p.AllInBytes }))
}

func (r *mqlOpensearchNode) indexingPressureCurrentCoordinatingBytes() (int64, error) {
	return r.indexingPressureValue(&r.IndexingPressureCurrentCoordinatingBytes,
		pressureCurrent(func(p *opensearchapi.NodesStatsPressureMemory) *int64 { return p.CoordinatingInBytes }))
}

func (r *mqlOpensearchNode) indexingPressureCurrentPrimaryBytes() (int64, error) {
	return r.indexingPressureValue(&r.IndexingPressureCurrentPrimaryBytes,
		pressureCurrent(func(p *opensearchapi.NodesStatsPressureMemory) *int64 { return p.PrimaryInBytes }))
}

func (r *mqlOpensearchNode) indexingPressureCurrentReplicaBytes() (int64, error) {
	return r.indexingPressureValue(&r.IndexingPressureCurrentReplicaBytes,
		pressureCurrent(func(p *opensearchapi.NodesStatsPressureMemory) *int64 { return p.ReplicaInBytes }))
}

func (r *mqlOpensearchNode) indexingPressureCoordinatingRejections() (int64, error) {
	return r.indexingPressureValue(&r.IndexingPressureCoordinatingRejections,
		pressureTotal(func(p *opensearchapi.NodesStatsPressureMemory) *int64 { return p.CoordinatingRejections }))
}

func (r *mqlOpensearchNode) indexingPressurePrimaryRejections() (int64, error) {
	return r.indexingPressureValue(&r.IndexingPressurePrimaryRejections,
		pressureTotal(func(p *opensearchapi.NodesStatsPressureMemory) *int64 { return p.PrimaryRejections }))
}

func (r *mqlOpensearchNode) indexingPressureReplicaRejections() (int64, error) {
	return r.indexingPressureValue(&r.IndexingPressureReplicaRejections,
		pressureTotal(func(p *opensearchapi.NodesStatsPressureMemory) *int64 { return p.ReplicaRejections }))
}
