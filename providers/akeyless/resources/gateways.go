// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/akeyless/connection"
	"go.mondoo.com/mql/types"
)

func (r *mqlAkeyless) gateways() ([]any, error) {
	list, err := akeylessConn(r.MqlRuntime).Gateways(context.Background())
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(list))
	for i := range list {
		m, err := newGateway(r.MqlRuntime, &list[i])
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

type mqlAkeylessGatewayInternal struct {
	cacheAllowedAccessIDs []string
	cacheDefaultKeyID     *int64
}

// gatewayCacheID is the cache key of a gateway cluster: its numeric ID, or,
// when the answer carries none, its cluster name. Cluster names are unique
// in an account. The two forms carry different prefixes, so a cluster named
// like another cluster's ID cannot share its cache entry.
func gatewayCacheID(g *connection.Gateway) string {
	if id := idString(g.ID); id != "" {
		return "akeyless.gateway/id/" + id
	}
	return "akeyless.gateway/name/" + g.ClusterName
}

func newGateway(runtime *plugin.Runtime, g *connection.Gateway) (*mqlAkeylessGateway, error) {
	res, err := CreateResource(runtime, "akeyless.gateway", map[string]*llx.RawData{
		"__id":                  llx.StringData(gatewayCacheID(g)),
		"id":                    llx.IntDataPtr(g.ID),
		"name":                  llx.StringData(g.ClusterName),
		"displayName":           llx.StringData(g.DisplayName),
		"url":                   llx.StringData(g.ClusterURL),
		"status":                llx.StringData(g.Status),
		"statusDescription":     llx.StringData(g.StatusDescription),
		"serverlessType":        llx.StringData(g.ServerlessType),
		"customerFragmentIds":   llx.ArrayData(strSlice(g.CustomerFragmentIDs), types.String),
		"defaultSecretLocation": llx.StringData(g.DefaultSecretLocation),
		"kerberosAuthEnabled":   llx.BoolDataPtr(g.IsKerberosAuthEnabled),
		"ldapAuthEnabled":       llx.BoolDataPtr(g.IsLdapAuthEnabled),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlAkeylessGateway)
	m.cacheAllowedAccessIDs = g.AllowedAccessIDs
	m.cacheDefaultKeyID = g.DefaultProtectionKeyID
	return m, nil
}

func (r *mqlAkeylessGateway) allowedAuthMethods() ([]any, error) {
	res := []any{}
	for _, id := range r.cacheAllowedAccessIDs {
		am, err := findAuthMethod(r.MqlRuntime, id)
		if err != nil {
			return nil, err
		}
		if am != nil {
			res = append(res, am)
		}
	}
	return res, nil
}

func (r *mqlAkeylessGateway) defaultProtectionKey() (*mqlAkeylessItem, error) {
	var item *mqlAkeylessItem
	var err error
	// 0 is what the API sends when the gateway uses the account default key.
	if r.cacheDefaultKeyID != nil && *r.cacheDefaultKeyID != 0 {
		item, err = findItem(r.MqlRuntime, r.cacheDefaultKeyID, "")
		if err != nil {
			return nil, err
		}
	}
	if item == nil {
		nullResource(&r.DefaultProtectionKey)
	}
	return item, nil
}

// findGateway returns the gateway with the given ID, or nil when the account
// lists none.
func findGateway(runtime *plugin.Runtime, id int64) (*mqlAkeylessGateway, error) {
	g, err := akeylessConn(runtime).GatewayByID(context.Background(), id)
	if err != nil {
		return nil, connection.Classify(err)
	}
	if g == nil {
		return nil, nil
	}
	return newGateway(runtime, g)
}
