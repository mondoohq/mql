// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"slices"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/okta/connection"
	"go.mondoo.com/mql/providers/okta/resources/sdk"
	"go.mondoo.com/mql/types"
)

// mqlOktaApiTokenInternal caches the owning user's id so the typed user()
// accessor can resolve without exposing a deprecated public field.
type mqlOktaApiTokenInternal struct {
	cacheUserId string
}

// oktaApiTokenArgs builds the okta.api.token resource fields. A token without a
// network condition leaves the network fields null: nothing was reported, which
// is not the same as a token that works from anywhere.
func oktaApiTokenArgs(t *sdk.ApiToken) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"id":                llx.StringData(t.Id),
		"name":              llx.StringData(t.Name),
		"clientName":        llx.StringData(t.ClientName),
		"created":           llx.TimeDataPtr(t.Created),
		"expiresAt":         llx.TimeDataPtr(t.ExpiresAt),
		"lastUpdated":       llx.TimeDataPtr(t.LastUpdated),
		"tokenWindow":       llx.StringData(t.TokenWindow),
		"networkConnection": llx.NilData,
		"networkInclude":    llx.NilData,
		"networkExclude":    llx.NilData,
	}
	if t.Network != nil && t.Network.Connection != "" {
		args["networkConnection"] = llx.StringData(t.Network.Connection)
		args["networkInclude"] = llx.ArrayData(convert.SliceAnyToInterface(t.Network.Include), types.String)
		args["networkExclude"] = llx.ArrayData(convert.SliceAnyToInterface(t.Network.Exclude), types.String)
	}
	return args
}

// apiTokens lists API tokens for the org. Requires Super Admin privileges
// (the /api/v1/api-tokens endpoint).
func (o *mqlOkta) apiTokens() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OktaConnection)

	ctx := context.Background()
	apiSupplement := conn.ApiExtension()

	tokens, err := apiSupplement.ListApiTokens(ctx, queryLimit)
	if err != nil {
		return nil, err
	}

	list := []any{}
	for _, t := range tokens {
		r, err := CreateResource(o.MqlRuntime, "okta.api.token", oktaApiTokenArgs(t))
		if err != nil {
			return nil, err
		}
		mqlToken := r.(*mqlOktaApiToken)
		mqlToken.cacheUserId = t.UserId
		list = append(list, mqlToken)
	}
	return list, nil
}

func (o *mqlOktaApiToken) id() (string, error) {
	return "okta.api.token/" + o.Id.Data, o.Id.Error
}

// user resolves the typed user this API token was issued for. The runtime
// caches okta.user instances keyed by id, so repeated lookups across api
// tokens (and other resources) reuse a single GetUser call.
func (o *mqlOktaApiToken) user() (*mqlOktaUser, error) {
	if o.cacheUserId == "" {
		o.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	r, err := NewResource(o.MqlRuntime, "okta.user", map[string]*llx.RawData{
		"id": llx.StringData(o.cacheUserId),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlOktaUser), nil
}

func (o *mqlOktaApiToken) includedNetworks() ([]any, error) {
	return resolveOktaNetworkRefs(o.MqlRuntime, &o.NetworkInclude, &o.IncludedNetworks)
}

func (o *mqlOktaApiToken) excludedNetworks() ([]any, error) {
	return resolveOktaNetworkRefs(o.MqlRuntime, &o.NetworkExclude, &o.ExcludedNetworks)
}

// resolveOktaNetworkRefs returns the network zones that a zone list names by
// id, reading them from the org's zone collection so that several tokens share
// one listing. A list that names no zone answers without reading any.
func resolveOktaNetworkRefs(runtime *plugin.Runtime, ids *plugin.TValue[[]any], field *plugin.TValue[[]any]) ([]any, error) {
	if ids.Error != nil {
		return nil, ids.Error
	}
	if ids.IsNull() {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if len(ids.Data) == 0 {
		return []any{}, nil
	}

	root, err := NewResource(runtime, "okta", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	zones := root.(*mqlOkta).GetNetworks()
	if zones.Error != nil {
		return nil, zones.Error
	}

	list := []any{}
	for _, z := range zones.Data {
		zone, ok := z.(*mqlOktaNetwork)
		if ok && slices.Contains(ids.Data, any(zone.Id.Data)) {
			list = append(list, zone)
		}
	}
	return list, nil
}
