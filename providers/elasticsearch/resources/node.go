// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sort"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// pathNodesHTTP lists every node with the addresses of its HTTP API.
const pathNodesHTTP = "/_nodes/http?filter_path=_nodes,nodes.*.name,nodes.*.version,nodes.*.roles,nodes.*.http"

type esNodes struct {
	Nodes struct {
		Failed int64 `json:"failed"`
	} `json:"_nodes"`
	ByID map[string]esNode `json:"nodes"`
}

type esNode struct {
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Roles   []string `json:"roles"`
	// HTTP is nil when the node did not report its HTTP API.
	HTTP *struct {
		BoundAddress   []string `json:"bound_address"`
		PublishAddress string   `json:"publish_address"`
	} `json:"http"`
}

func (r *mqlElasticsearchCluster) nodes() ([]any, error) {
	var resp esNodes
	if err := esConnection(r.MqlRuntime).Get(pathNodesHTTP, &resp); err != nil {
		return nil, refusal(err, "monitor")
	}
	if resp.Nodes.Failed > 0 {
		// A node that did not answer is a partial result (ADR 046 §8): keep
		// the nodes that did.
		log.Warn().Int64("failed", resp.Nodes.Failed).Msg("elasticsearch> some nodes did not answer the nodes API")
	}

	ids := make([]string, 0, len(resp.ByID))
	for id := range resp.ByID {
		ids = append(ids, id)
	}
	sort.Strings(ids)

	list := make([]any, 0, len(ids))
	for _, id := range ids {
		args := nodeArgs(id, resp.ByID[id])
		args["__id"] = llx.StringData(r.__id + "/node/" + id)
		res, err := CreateResource(r.MqlRuntime, "elasticsearch.node", args)
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// nodeArgs maps one node of the nodes info answer to its MQL field values.
func nodeArgs(id string, n esNode) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"id":                 llx.StringData(id),
		"name":               llx.StringData(n.Name),
		"version":            llx.StringData(n.Version),
		"roles":              llx.ArrayData(toStringSlice(n.Roles), types.String),
		"httpBoundAddresses": llx.NilData,
		"httpPublishAddress": llx.NilData,
	}
	if n.HTTP != nil {
		args["httpBoundAddresses"] = llx.ArrayData(toStringSlice(n.HTTP.BoundAddress), types.String)
		args["httpPublishAddress"] = nonEmptyString(n.HTTP.PublishAddress)
	}
	return args
}
