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

// errNoPeering is the cause attached to the peering list on an agent older
// than Consul 1.13, which serves no peering endpoint.
var errNoPeering = errors.New("the Consul agent serves no peering endpoint; cluster peering needs Consul 1.13 or later")

// peeringID builds the cache key of a peering. The identifier Consul assigns is
// unique in the datacenter; the partition and name are the fallback when a
// response carries none.
func peeringID(p *consulapi.Peering) string {
	if p.ID != "" {
		return p.ID
	}
	return url.PathEscape(p.Partition) + "/" + url.PathEscape(p.Name)
}

func (r *mqlConsul) peerings() ([]any, error) {
	client, err := consulClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	scopes, err := r.partitionScopes()
	if err != nil {
		return nil, err
	}

	// A peering belongs to a partition, so the call is scoped by partition
	// alone.
	var peerings []*consulapi.Peering
	for _, scope := range scopes {
		scoped, meta, err := client.Peerings().List(context.Background(), scope.queryOptions(false))
		if err != nil {
			if isNotFound(err) {
				return nil, llx.NotApplicable(errNoPeering)
			}
			return nil, classifyError(err, "peering:read")
		}
		if err := errResultsFiltered(meta, "peerings", "peering:read"); err != nil {
			return nil, err
		}
		peerings = append(peerings, scoped...)
	}

	res := make([]any, 0, len(peerings))
	for _, p := range peerings {
		if p == nil {
			continue
		}
		mqlPeering, err := CreateResource(r.MqlRuntime, "consul.peering", map[string]*llx.RawData{
			"__id":                llx.StringData(peeringID(p)),
			"id":                  llx.StringData(p.ID),
			"name":                llx.StringData(p.Name),
			"partition":           llx.StringData(p.Partition),
			"state":               llx.StringData(string(p.State)),
			"peerId":              llx.StringData(p.PeerID),
			"peerServerName":      llx.StringData(p.PeerServerName),
			"peerServerAddresses": llx.ArrayData(convert.SliceAnyToInterface(p.PeerServerAddresses), types.String),
			"remoteDatacenter":    llx.StringData(p.Remote.Datacenter),
			"remotePartition":     llx.StringData(p.Remote.Partition),
			"importedServices":    llx.ArrayData(convert.SliceAnyToInterface(p.StreamStatus.ImportedServices), types.String),
			"exportedServices":    llx.ArrayData(convert.SliceAnyToInterface(p.StreamStatus.ExportedServices), types.String),
			"lastHeartbeatAt":     llx.TimeDataPtr(p.StreamStatus.LastHeartbeat),
			"meta":                llx.MapData(convert.MapToInterfaceMap(p.Meta), types.String),
			"deletedAt":           llx.TimeDataPtr(p.DeletedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlPeering)
	}
	return res, nil
}

func initConsulPeering(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, ok := stringArg(args, "name")
	if !ok {
		return nil, nil, errors.New("consul.peering requires a name")
	}
	root, err := consulRoot(runtime)
	if err != nil {
		return nil, nil, err
	}
	peerings := root.GetPeerings()
	if peerings.Error != nil {
		return nil, nil, peerings.Error
	}
	var match []*mqlConsulPeering
	for _, item := range peerings.Data {
		p := item.(*mqlConsulPeering)
		if p.Name.Data == name {
			match = append(match, p)
		}
	}
	switch len(match) {
	case 0:
		return nil, nil, fmt.Errorf("consul.peering with name %q not found", name)
	case 1:
		return nil, match[0], nil
	default:
		return nil, nil, fmt.Errorf("consul.peering with name %q exists in several admin partitions", name)
	}
}
