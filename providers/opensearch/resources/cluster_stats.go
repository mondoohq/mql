// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// pathClusterStats reads the index count and store size out of the cluster
// stats. Every node reports its shards, so _nodes says whether all answered.
const pathClusterStats = "/_cluster/stats?filter_path=_nodes,indices.count,indices.store.size_in_bytes"

// pathUnassignedShards lists the shards no node holds, reduced to whether each
// is a primary.
const pathUnassignedShards = "/_cluster/state/routing_nodes?filter_path=routing_nodes.unassigned.primary"

type osClusterStats struct {
	Nodes struct {
		Failed int64 `json:"failed"`
	} `json:"_nodes"`
	Indices struct {
		Count *int64 `json:"count"`
		Store struct {
			SizeInBytes *int64 `json:"size_in_bytes"`
		} `json:"store"`
	} `json:"indices"`
}

type osUnassignedShards struct {
	RoutingNodes struct {
		Unassigned []struct {
			Primary bool `json:"primary"`
		} `json:"unassigned"`
	} `json:"routing_nodes"`
}

func (r *mqlOpensearchCluster) indexStats() (osClusterStats, error) {
	r.statsLock.Lock()
	defer r.statsLock.Unlock()
	if r.statsFetched {
		return r.stats, r.statsErr
	}
	var resp osClusterStats
	if err := osConnection(r.MqlRuntime).Get(pathClusterStats, &resp); err != nil {
		r.statsErr = refusal(err, permClusterHealth)
	} else if resp.Nodes.Failed > 0 {
		// The totals leave out the shards of a node that did not answer, so
		// they are not the totals of the cluster.
		log.Warn().Int64("failed", resp.Nodes.Failed).Msg("opensearch> some nodes did not answer the cluster stats API, index totals are unknown")
	} else {
		r.stats = resp
	}
	r.statsFetched = true
	return r.stats, r.statsErr
}

func (r *mqlOpensearchCluster) indexCount() (int64, error) {
	stats, err := r.indexStats()
	if err != nil {
		return 0, err
	}
	return intOrNull(&r.IndexCount, stats.Indices.Count), nil
}

func (r *mqlOpensearchCluster) indexStoreSizeBytes() (int64, error) {
	stats, err := r.indexStats()
	if err != nil {
		return 0, err
	}
	return intOrNull(&r.IndexStoreSizeBytes, stats.Indices.Store.SizeInBytes), nil
}

// intOrNull returns the value, or marks the field null when there is none.
func intOrNull(field *plugin.TValue[int64], v *int64) int64 {
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0
	}
	return *v
}

func (r *mqlOpensearchCluster) unassignedReplicaShardCount() (int64, error) {
	conn := osConnection(r.MqlRuntime)
	var health osHealth
	if err := conn.Get("/_cluster/health", &health); err != nil {
		return 0, refusal(err, permClusterHealth)
	}
	if n, ok := health.unassignedReplicas(); ok {
		return n, nil
	}

	var shards osUnassignedShards
	if err := conn.Get(pathUnassignedShards, &shards); err != nil {
		return 0, refusal(err, permClusterHealth)
	}
	var n int64
	for _, s := range shards.RoutingNodes.Unassigned {
		if !s.Primary {
			n++
		}
	}
	return n, nil
}

// unassignedReplicas derives the unassigned replica shards from the health
// answer. It cannot on a red cluster: the answer counts all unassigned shards
// together, and only yellow and green say that every primary is assigned.
func (h osHealth) unassignedReplicas() (int64, bool) {
	if h.UnassignedShards == 0 || h.Status == "yellow" {
		return h.UnassignedShards, true
	}
	return 0, false
}
