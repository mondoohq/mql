// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/gopcua/opcua"
	"github.com/gopcua/opcua/id"
	"github.com/gopcua/opcua/ua"
	"go.mondoo.com/mql/providers/opcua/connection"
)

func (o *mqlOpcua) id() (string, error) {
	return "opcua", nil
}

func (o *mqlOpcua) root() (*mqlOpcuaNode, error) {
	conn := o.MqlRuntime.Connection.(*connection.OpcuaConnection)
	client := conn.Client()

	ctx := context.Background()
	ndef, err := fetchNodeInfo(ctx, client, ua.NewNumericNodeID(0, id.RootFolder))
	if err != nil {
		return nil, err
	}
	return newMqlOpcuaNodeResource(o.MqlRuntime, ndef)
}

// resolve returns every node reachable from meta, each once. References can form
// cycles and several nodes can refer to the same one, so seen holds the IDs of
// the nodes already visited.
func resolve(ctx context.Context, client *opcua.Client, meta *nodeMeta, seen map[string]struct{}) ([]*nodeMeta, error) {
	nodeList := []*nodeMeta{}
	for _, refs := range [][]*nodeRef{meta.Organizes, meta.Properties, meta.Components} {
		for _, ref := range refs {
			key := ref.id.String()
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}

			child, err := fetchReferencedNode(ctx, client, ref)
			if err != nil {
				return nil, err
			}
			if child == nil {
				continue
			}
			nodeList = append(nodeList, child)
			resolved, err := resolve(ctx, client, child, seen)
			if err != nil {
				return nil, err
			}
			nodeList = append(nodeList, resolved...)
		}
	}
	return nodeList, nil
}

func (o *mqlOpcua) nodes() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OpcuaConnection)
	client := conn.Client()

	ctx := context.Background()

	nodeList := []*nodeMeta{}
	nInfo, err := fetchNodeInfo(ctx, client, ua.NewNumericNodeID(0, id.RootFolder))
	if err != nil {
		return nil, err
	}
	nodeList = append(nodeList, nInfo)
	resolved, err := resolve(ctx, client, nInfo, map[string]struct{}{nInfo.NodeID.String(): {}})
	if err != nil {
		return nil, err
	}
	nodeList = append(nodeList, resolved...)

	// convert list to interface
	res := []any{}
	for i := range nodeList {
		entry, err := newMqlOpcuaNodeResource(o.MqlRuntime, nodeList[i])
		if err != nil {
			return nil, err
		}
		res = append(res, entry)
	}
	return res, nil
}
