// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type apiPrivateEndpoint struct {
	ID            string `json:"id"`
	Description   string `json:"description"`
	CloudProvider string `json:"cloudProvider"`
	Region        string `json:"region"`
}

func privateEndpointID(orgID, endpointID string) string {
	return orgID + "/privateEndpoint/" + endpointID
}

func (r *mqlClickhousecloudOrganization) privateEndpoints() ([]any, error) {
	conn := clickhousecloudConn(r.MqlRuntime)
	var org struct {
		PrivateEndpoints []apiPrivateEndpoint `json:"privateEndpoints"`
	}
	if err := conn.Get(conn.Context(), "", &org); err != nil {
		return nil, refusal(err)
	}

	orgID := conn.OrgID()
	list := []any{}
	for _, pe := range org.PrivateEndpoints {
		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.privateEndpoint", map[string]*llx.RawData{
			"__id":          llx.StringData(privateEndpointID(orgID, pe.ID)),
			"id":            llx.StringData(pe.ID),
			"description":   llx.StringData(pe.Description),
			"cloudProvider": llx.StringData(pe.CloudProvider),
			"region":        llx.StringData(pe.Region),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// privateEndpoints resolves the service's private endpoint IDs against the
// organization's registered private endpoints, which are read once. An ID the
// organization does not list becomes an endpoint with only its id set.
func (r *mqlClickhousecloudService) privateEndpoints() ([]any, error) {
	ids := r.PrivateEndpointIds.Data
	if len(ids) == 0 {
		return []any{}, nil
	}

	org := r.cacheOrg
	if org == nil {
		res, err := NewResource(r.MqlRuntime, "clickhousecloud.organization", map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}
		org = res.(*mqlClickhousecloudOrganization)
	}
	known := org.GetPrivateEndpoints()
	if known.Error != nil {
		return nil, known.Error
	}
	byID := make(map[string]any, len(known.Data))
	for _, item := range known.Data {
		pe, ok := item.(*mqlClickhousecloudPrivateEndpoint)
		if !ok {
			return nil, errors.New("unexpected private endpoint type")
		}
		byID[pe.Id.Data] = pe
	}

	orgID := org.Id.Data
	list := make([]any, 0, len(ids))
	for _, raw := range ids {
		id, _ := raw.(string)
		if id == "" {
			continue
		}
		if pe, ok := byID[id]; ok {
			list = append(list, pe)
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "clickhousecloud.privateEndpoint", map[string]*llx.RawData{
			"__id":          llx.StringData(privateEndpointID(orgID, id)),
			"id":            llx.StringData(id),
			"description":   llx.NilData,
			"cloudProvider": llx.NilData,
			"region":        llx.NilData,
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// serviceWithOrg remembers the organization a service was listed under, so
// its accessors reuse the organization's cached lists.
func serviceWithOrg(res plugin.Resource, org *mqlClickhousecloudOrganization) {
	if svc, ok := res.(*mqlClickhousecloudService); ok {
		svc.cacheOrg = org
	}
}
