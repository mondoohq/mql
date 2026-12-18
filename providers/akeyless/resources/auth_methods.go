// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/akeyless/connection"
	"go.mondoo.com/mql/types"
)

func (r *mqlAkeyless) authMethods() ([]any, error) {
	list, err := akeylessConn(r.MqlRuntime).AuthMethods(context.Background())
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(list))
	for i := range list {
		m, err := newAuthMethod(r.MqlRuntime, &list[i])
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

type mqlAkeylessAuthMethodInternal struct {
	cacheRoleAssocs []connection.AuthMethodRoleAssociation
	cacheGatewayIDs []int64
}

func newAuthMethod(runtime *plugin.Runtime, a *connection.AuthMethod) (*mqlAkeylessAuthMethod, error) {
	info := a.AccessInfo
	if info == nil {
		info = &connection.AuthMethodAccessInfo{}
	}
	rules, err := info.AccessRules()
	if err != nil {
		return nil, fmt.Errorf("auth method %s: decode access rules: %w", a.Name, err)
	}
	var rulesData *llx.RawData
	if rules == nil {
		rulesData = llx.NilData
	} else {
		rulesData = llx.DictData(rules)
	}
	expirations := []any{}
	for _, e := range a.ExpirationEvents {
		if e.SecondsBefore != nil {
			expirations = append(expirations, *e.SecondsBefore)
		}
	}

	res, err := CreateResource(runtime, "akeyless.authMethod", map[string]*llx.RawData{
		"__id":                          llx.StringData("akeyless.authMethod/" + a.AccessID),
		"accessId":                      llx.StringData(a.AccessID),
		"id":                            llx.IntDataPtr(a.ID),
		"name":                          llx.StringData(a.Name),
		"description":                   llx.StringData(a.Description),
		"type":                          llx.StringData(info.RulesType),
		"accessIdAlias":                 llx.StringData(info.AccessIDAlias),
		"owner":                         llx.StringData(a.Owner),
		"expiresAt":                     llx.TimeDataPtr(unixTime(info.AccessExpires)),
		"boundIps":                      llx.ArrayData(strSlice(connection.SplitCIDRs(info.CidrWhitelist)), types.String),
		"gatewayBoundIps":               llx.ArrayData(strSlice(connection.SplitCIDRs(info.GwCidrWhitelist)), types.String),
		"jwtTtlMinutes":                 llx.IntDataPtr(info.JwtTTL),
		"forceSubClaims":                llx.BoolDataPtr(info.ForceSubClaims),
		"auditLogsClaims":               llx.ArrayData(strSlice(info.AuditLogsClaims), types.String),
		"productTypes":                  llx.ArrayData(strSlice(info.ProductTypes), types.String),
		"allowedClientTypes":            llx.ArrayData(strSlice(info.AllowedClientType), types.String),
		"enforceClientType":             llx.BoolDataPtr(info.EnforceClientType),
		"deleteProtection":              llx.BoolDataPtr(a.DeleteProtection),
		"approved":                      llx.BoolDataPtr(a.IsApproved),
		"accessRules":                   rulesData,
		"expirationEventsSecondsBefore": llx.ArrayData(expirations, types.Int),
		"createdAt":                     llx.TimeDataPtr(nonZeroTime(a.CreationDate)),
		"updatedAt":                     llx.TimeDataPtr(nonZeroTime(a.ModificationDate)),
		"lastAccessedAt":                llx.TimeDataPtr(nonZeroTime(a.AccessDate)),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlAkeylessAuthMethod)
	m.cacheRoleAssocs = a.RoleAssociations
	m.cacheGatewayIDs = a.AssociatedGwIDs
	return m, nil
}

func (r *mqlAkeylessAuthMethod) roleAssociations() ([]any, error) {
	res := make([]any, 0, len(r.cacheRoleAssocs))
	for _, a := range r.cacheRoleAssocs {
		m, err := newRoleAssociation(r.MqlRuntime, roleAssociation{
			id:            a.AssocID,
			roleName:      a.RoleName,
			accessID:      r.AccessId.Data,
			subClaims:     a.AuthMethodSubClaims,
			caseSensitive: a.IsSubClaimsCaseSensitive,
		})
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

func (r *mqlAkeylessAuthMethod) gateways() ([]any, error) {
	res := []any{}
	for _, id := range r.cacheGatewayIDs {
		g, err := findGateway(r.MqlRuntime, id)
		if err != nil {
			return nil, err
		}
		if g != nil {
			res = append(res, g)
		}
	}
	return res, nil
}

// findAuthMethod returns the auth method with the given access ID, or nil
// when the account lists none.
func findAuthMethod(runtime *plugin.Runtime, accessID string) (*mqlAkeylessAuthMethod, error) {
	if accessID == "" {
		return nil, nil
	}
	am, err := akeylessConn(runtime).AuthMethodByAccessID(context.Background(), accessID)
	if err != nil {
		return nil, connection.Classify(err)
	}
	if am == nil {
		return nil, nil
	}
	return newAuthMethod(runtime, am)
}

// roles resolves the roles of the auth method's role associations through
// the cached role list. A role named twice is listed once; a role the
// account does not list is left out.
func (r *mqlAkeylessAuthMethod) roles() ([]any, error) {
	res := []any{}
	seen := map[string]bool{}
	for _, a := range r.cacheRoleAssocs {
		key := connection.PathKey(a.RoleName)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		role, err := findRole(r.MqlRuntime, a.RoleName)
		if err != nil {
			return nil, err
		}
		if role != nil {
			res = append(res, role)
		}
	}
	return res, nil
}
