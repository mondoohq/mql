// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

type apiIntegrationRecord struct {
	ID                         int64    `json:"id"`
	DisplayName                string   `json:"displayName"`
	Enabled                    *bool    `json:"enabled"`
	AppType                    string   `json:"appType"`
	ClientID                   string   `json:"clientId"`
	AccessTokenLifetimeSeconds *int64   `json:"accessTokenLifetimeSeconds"`
	AuthorizationScopes        []string `json:"authorizationScopes"`
}

type apiRoleRecord struct {
	ID          jamfID   `json:"id"`
	DisplayName string   `json:"displayName"`
	Privileges  []string `json:"privileges"`
}

type mqlJamfApiIntegrationInternal struct {
	// cacheRoleNames holds the authorization scopes, which are the display
	// names of the granted API roles.
	cacheRoleNames []string
}

func (r *mqlJamf) apiIntegrations() ([]any, error) {
	integrations, err := listPages(apiGet(r.MqlRuntime), "/api/v1/api-integrations", "Read API Integrations",
		func(i apiIntegrationRecord) string { return strconv.FormatInt(i.ID, 10) })
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, i := range integrations {
		item, err := CreateResource(r.MqlRuntime, "jamf.apiIntegration", map[string]*llx.RawData{
			"id":                         llx.IntData(i.ID),
			"name":                       llx.StringData(i.DisplayName),
			"enabled":                    llx.BoolDataPtr(i.Enabled),
			"appType":                    llx.StringData(i.AppType),
			"clientId":                   llx.StringData(i.ClientID),
			"accessTokenLifetimeSeconds": llx.IntDataPtr(i.AccessTokenLifetimeSeconds),
		})
		if err != nil {
			return nil, err
		}
		integration := item.(*mqlJamfApiIntegration)
		integration.cacheRoleNames = i.AuthorizationScopes
		res = append(res, integration)
	}
	return res, nil
}

func (r *mqlJamf) apiRoles() ([]any, error) {
	roles, err := listPages(apiGet(r.MqlRuntime), "/api/v1/api-roles", "Read API Roles",
		func(role apiRoleRecord) string { return string(role.ID) })
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, role := range roles {
		item, err := CreateResource(r.MqlRuntime, "jamf.apiRole", map[string]*llx.RawData{
			"id":         llx.StringData(string(role.ID)),
			"name":       llx.StringData(role.DisplayName),
			"privileges": llx.ArrayData(strSlice(role.Privileges), types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, item)
	}
	return res, nil
}

func (i *mqlJamfApiIntegration) id() (string, error) {
	return "jamf.apiIntegration/" + strconv.FormatInt(i.Id.Data, 10), nil
}

func (r *mqlJamfApiRole) id() (string, error) {
	return "jamf.apiRole/" + r.Id.Data, nil
}

// roles resolves the integration's authorization scopes to API roles.
func (i *mqlJamfApiIntegration) roles() ([]any, error) {
	res := []any{}
	if len(i.cacheRoleNames) == 0 {
		return res, nil
	}
	root, err := jamfRoot(i.MqlRuntime)
	if err != nil {
		return nil, err
	}
	roles := root.GetApiRoles()
	if roles.Error != nil {
		return nil, roles.Error
	}
	byName := make(map[string]any, len(roles.Data))
	for _, r := range roles.Data {
		byName[r.(*mqlJamfApiRole).Name.Data] = r
	}
	for _, name := range i.cacheRoleNames {
		role, ok := byName[name]
		if !ok {
			log.Warn().Str("integration", i.Name.Data).Str("role", name).Msg("jamf: API client holds a role that is not listed")
			continue
		}
		res = append(res, role)
	}
	return res, nil
}

// integrations returns the API clients holding the role.
func (r *mqlJamfApiRole) integrations() ([]any, error) {
	root, err := jamfRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	integrations := root.GetApiIntegrations()
	if integrations.Error != nil {
		return nil, integrations.Error
	}
	res := []any{}
	for _, i := range integrations.Data {
		for _, name := range i.(*mqlJamfApiIntegration).cacheRoleNames {
			if name == r.Name.Data {
				res = append(res, i)
				break
			}
		}
	}
	return res, nil
}
