// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// connectionProfiles lists the connection profiles defined in the tenant.
func (a *mqlAuth0) connectionProfiles() ([]any, error) {
	ctx := context.Background()
	page, err := a.conn().Client().ConnectionProfiles.List(ctx, &management.ListConnectionProfileRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		cerr := classifyAuth0Error(err, "read:connection_profiles")
		if !plugin.StructuredErrors() && isRefusal(cerr) {
			log.Debug().Err(err).Msg("auth0> connection profiles are not readable; reporting null")
			return nil, nil
		}
		return nil, cerr
	}

	all := make([]any, 0, len(list))
	for _, p := range list {
		if p == nil || p.ID == nil || *p.ID == "" {
			continue
		}
		args, err := connectionProfileArgs(p)
		if err != nil {
			return nil, err
		}
		r, err := CreateResource(a.MqlRuntime, "auth0.connectionProfile", args)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// connectionProfileArgs maps an SDK connection profile to the MQL field values.
// Settings the profile does not configure are null.
func connectionProfileArgs(p *management.ConnectionProfile) (map[string]*llx.RawData, error) {
	var showAsButton, assignMembership, domainVerification, crossAppDefault *string
	if p.Organization != nil {
		showAsButton = enumPtr(p.Organization.ShowAsButton)
		assignMembership = enumPtr(p.Organization.AssignMembershipOnLogin)
	}
	if p.DomainAliasesConfig != nil {
		domainVerification = enumVal(p.DomainAliasesConfig.DomainVerification)
	}

	var enabledFeatures []management.EnabledFeaturesEnum
	if p.EnabledFeatures != nil {
		enabledFeatures = *p.EnabledFeatures
	}

	var scimScopes []management.ConnectionProfileProvisioningSCIMTokenScopeEnum
	var scimDefaultExpiry, scimMaxExpiry *int
	var syncUsers *bool
	if prov := p.Provisioning; prov != nil {
		if prov.SCIM != nil && prov.SCIM.Tokens != nil {
			tokens := prov.SCIM.Tokens
			scimScopes = tokens.Scopes
			if tokens.DefaultExpiry != nil {
				scimDefaultExpiry = *tokens.DefaultExpiry
			}
			if tokens.MaxAllowedExpiry != nil {
				scimMaxExpiry = *tokens.MaxAllowedExpiry
			}
		}
		if prov.GoogleWorkspace != nil {
			sync := prov.GoogleWorkspace.SyncUsers
			syncUsers = &sync
		}
	}

	var crossAppAllowed []management.ConnectionProfileCrossAppAccessResourceAppStatusValueEnum
	if p.CrossAppAccessResourceApp != nil && p.CrossAppAccessResourceApp.Status != nil {
		status := p.CrossAppAccessResourceApp.Status
		crossAppDefault = enumVal(status.DefaultValue)
		if status.AllowedValues != nil {
			crossAppAllowed = *status.AllowedValues
		}
	}

	// any, not map[string]any, so an absent value stays a null dict.
	var overrides any
	if p.StrategyOverrides != nil {
		d, err := jsonDict(p.StrategyOverrides)
		if err != nil {
			return nil, err
		}
		overrides = d
	}

	return map[string]*llx.RawData{
		"id":                            llx.StringDataPtr(p.ID),
		"name":                          llx.StringDataPtr(p.Name),
		"connectionNamePrefixTemplate":  llx.StringDataPtr(p.ConnectionNamePrefixTemplate),
		"enabledFeatures":               llx.ArrayData(strList(enabledFeatures), types.String),
		"showAsButton":                  llx.StringDataPtr(showAsButton),
		"assignMembershipOnLogin":       llx.StringDataPtr(assignMembership),
		"domainVerification":            llx.StringDataPtr(domainVerification),
		"scimTokenScopes":               llx.ArrayData(strList(scimScopes), types.String),
		"scimTokenDefaultExpiry":        llx.IntDataPtr(scimDefaultExpiry),
		"scimTokenMaxAllowedExpiry":     llx.IntDataPtr(scimMaxExpiry),
		"googleWorkspaceSyncUsers":      llx.BoolDataPtr(syncUsers),
		"crossAppAccessDefaultStatus":   llx.StringDataPtr(crossAppDefault),
		"crossAppAccessAllowedStatuses": llx.ArrayData(strList(crossAppAllowed), types.String),
		"strategyOverrides":             llx.DictData(overrides),
	}, nil
}

func (p *mqlAuth0ConnectionProfile) id() (string, error) {
	return "auth0.connectionProfile/" + p.Id.Data, nil
}
