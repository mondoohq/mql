// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/heroku/connection"
)

// identityProviderDict describes an identity provider. It is nil when there is
// none, so the field reads null rather than an empty dict.
func identityProviderDict(id, name, ownerID, ownerName, ownerType string) map[string]any {
	if id == "" && name == "" {
		return nil
	}
	return map[string]any{
		"id":        id,
		"name":      name,
		"ownerId":   ownerID,
		"ownerName": ownerName,
		"ownerType": ownerType,
	}
}

type mqlHerokuAccountInternal struct {
	defaultTeamID string
}

func initHerokuAccount(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	acc, err := herokuConn(runtime).Account(context.Background())
	if err != nil {
		return nil, nil, err
	}

	var idp map[string]any
	if p := acc.IdentityProvider; p != nil {
		idp = identityProviderDict(p.ID, p.Name, p.Owner.ID, p.Owner.Name, p.Owner.Type)
	}

	res := map[string]*llx.RawData{
		"__id":             llx.StringData(acc.ID),
		"id":               llx.StringData(acc.ID),
		"email":            llx.StringData(acc.Email),
		"name":             llx.StringDataPtr(acc.Name),
		"twoFactorEnabled": llx.BoolData(acc.TwoFactorAuthentication),
		"federated":        llx.BoolData(acc.Federated),
		"identityProvider": llx.DictData(idp),
		"verified":         llx.BoolData(acc.Verified),
		"betaEnabled":      llx.BoolData(acc.Beta),
		"trackingAllowed":  llx.BoolData(acc.AllowTracking),
		"lastLoginAt":      llx.TimeDataPtr(acc.LastLogin),
		"suspendedAt":      llx.TimeDataPtr(acc.SuspendedAt),
		"delinquentAt":     llx.TimeDataPtr(acc.DelinquentAt),
		"createdAt":        timeData(acc.CreatedAt),
		"updatedAt":        timeData(acc.UpdatedAt),
	}
	obj, err := CreateResource(runtime, "heroku.account", res)
	if err != nil {
		return nil, nil, err
	}
	account := obj.(*mqlHerokuAccount)
	if acc.DefaultTeam != nil {
		account.defaultTeamID = acc.DefaultTeam.ID
	}
	return nil, account, nil
}

func (r *mqlHerokuAccount) defaultTeam() (*mqlHerokuTeam, error) {
	if r.defaultTeamID == "" {
		r.DefaultTeam.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return teamRef(r.MqlRuntime, r.defaultTeamID)
}

func (r *mqlHerokuAccount) features() ([]any, error) {
	features, err := herokuConn(r.MqlRuntime).Client().AccountFeatureList(context.Background(), connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeIdentity)
	}
	res := make([]any, 0, len(features))
	for i := range features {
		f := &features[i]
		obj, err := CreateResource(r.MqlRuntime, "heroku.account.feature", map[string]*llx.RawData{
			"__id":        llx.StringData(r.Id.Data + "/feature/" + f.ID),
			"id":          llx.StringData(f.ID),
			"name":        llx.StringData(f.Name),
			"displayName": llx.StringData(f.DisplayName),
			"description": llx.StringData(f.Description),
			"enabled":     llx.BoolData(f.Enabled),
			"state":       llx.StringData(f.State),
			"docUrl":      stringData(f.DocURL),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}
