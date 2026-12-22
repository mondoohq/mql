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

type esClusterStats struct {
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

type esUnassignedShards struct {
	RoutingNodes struct {
		Unassigned []struct {
			Primary bool `json:"primary"`
		} `json:"unassigned"`
	} `json:"routing_nodes"`
}

func (r *mqlElasticsearchCluster) indexStats() (esClusterStats, error) {
	r.statsLock.Lock()
	defer r.statsLock.Unlock()
	if r.statsFetched {
		return r.stats, r.statsErr
	}
	var resp esClusterStats
	if err := esConnection(r.MqlRuntime).Get(pathClusterStats, &resp); err != nil {
		r.statsErr = refusal(err, "monitor")
	} else if resp.Nodes.Failed > 0 {
		// The totals leave out the shards of a node that did not answer, so
		// they are not the totals of the cluster.
		log.Warn().Int64("failed", resp.Nodes.Failed).Msg("elasticsearch> some nodes did not answer the cluster stats API, index totals are unknown")
	} else {
		r.stats = resp
	}
	r.statsFetched = true
	return r.stats, r.statsErr
}

func (r *mqlElasticsearchCluster) indexCount() (int64, error) {
	stats, err := r.indexStats()
	if err != nil {
		return 0, err
	}
	return intOrNull(&r.IndexCount, stats.Indices.Count), nil
}

func (r *mqlElasticsearchCluster) indexStoreSizeBytes() (int64, error) {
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

func (r *mqlElasticsearchCluster) unassignedReplicaShardCount() (int64, error) {
	conn := esConnection(r.MqlRuntime)
	var health esHealth
	if err := conn.Get("/_cluster/health", &health); err != nil {
		return 0, refusal(err, "monitor")
	}
	if n, ok := health.unassignedReplicas(); ok {
		return n, nil
	}

	var shards esUnassignedShards
	if err := conn.Get(pathUnassignedShards, &shards); err != nil {
		return 0, refusal(err, "monitor")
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
// answer. It cannot on a red cluster whose release does not count the
// unassigned primaries: only yellow and green say that every primary is
// assigned.
func (h esHealth) unassignedReplicas() (int64, bool) {
	switch {
	case h.UnassignedPrimaryShards != nil:
		return h.UnassignedShards - *h.UnassignedPrimaryShards, true
	case h.UnassignedShards == 0, h.Status == "yellow":
		return h.UnassignedShards, true
	}
	return 0, false
}
