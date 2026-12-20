// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

func (r *mqlDuo) integrations() ([]any, error) {
	integrations, err := cachedIntegrations(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(integrations))
	for _, in := range integrations {
		res, err := newMqlDuoIntegration(r.MqlRuntime, in)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

type mqlDuoIntegrationInternal struct {
	cachePolicyKey         string
	cacheGroupIDs          []string
	cacheBusinessOwnerIDs  []string
	cacheTechnicalOwnerIDs []string
}

func newMqlDuoIntegration(runtime *plugin.Runtime, in apiIntegration) (*mqlDuoIntegration, error) {
	networks := []string(in.NetworksForAPIAccess)
	if networks == nil {
		networks = []string{}
	}
	compliance := in.ComplianceRequirements
	if compliance == nil {
		compliance = []string{}
	}
	res, err := CreateResource(runtime, "duo.integration", map[string]*llx.RawData{
		"__id":                        llx.StringData(in.IntegrationKey),
		"integrationKey":              llx.StringData(in.IntegrationKey),
		"name":                        llx.StringData(in.Name),
		"type":                        llx.StringData(in.Type),
		"notes":                       llx.StringData(in.Notes),
		"greeting":                    llx.StringData(in.Greeting),
		"enrollPolicy":                llx.StringData(in.EnrollPolicy),
		"userAccess":                  llx.StringDataPtr(in.UserAccess),
		"selfServiceAllowed":          llx.BoolDataPtr(in.SelfServiceAllowed.Ptr()),
		"usernameNormalizationPolicy": llx.StringDataPtr(in.UsernameNormalizationPolicy),
		"networksForApiAccess":        strSliceData(networks),
		"framelessAuthPromptEnabled":  llx.BoolDataPtr(in.FramelessAuthPromptEnabled.Ptr()),
		"universalPromptEnabled":      llx.BoolDataPtr(in.PromptV4Enabled.Ptr()),
		"webReferersEnabled":          llx.BoolDataPtr(in.WebReferersEnabled.Ptr()),
		"sensitivityLevel":            llx.StringDataPtr(in.SensitivityLevel),
		"complianceRequirements":      strSliceData(compliance),
		"adminApiPermissions":         adminAPIPermissionsData(in),
	})
	if err != nil {
		return nil, err
	}
	mqlIn := res.(*mqlDuoIntegration)
	mqlIn.cachePolicyKey = in.PolicyKey
	mqlIn.cacheGroupIDs = in.GroupsAllowed
	for _, o := range in.BusinessOwners {
		mqlIn.cacheBusinessOwnerIDs = append(mqlIn.cacheBusinessOwnerIDs, o.Ukey)
	}
	for _, o := range in.TechnicalOwners {
		mqlIn.cacheTechnicalOwnerIDs = append(mqlIn.cacheTechnicalOwnerIDs, o.Ukey)
	}
	return mqlIn, nil
}

func (r *mqlDuoIntegration) id() (string, error) {
	return r.IntegrationKey.Data, nil
}

func (r *mqlDuoIntegration) groupsAllowed() ([]any, error) {
	return resolveGroups(r.MqlRuntime, r.cacheGroupIDs)
}

func (r *mqlDuoIntegration) businessOwners() ([]any, error) {
	return resolveUsers(r.MqlRuntime, r.cacheBusinessOwnerIDs)
}

func (r *mqlDuoIntegration) technicalOwners() ([]any, error) {
	return resolveUsers(r.MqlRuntime, r.cacheTechnicalOwnerIDs)
}

func (r *mqlDuoIntegration) policy() (*mqlDuoPolicy, error) {
	if r.cachePolicyKey == "" {
		r.Policy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	policies, err := policiesByKey(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if p, ok := policies.get(r.cachePolicyKey); ok {
		return newMqlDuoPolicy(r.MqlRuntime, p)
	}
	log.Debug().Str("integration", r.IntegrationKey.Data).Str("policy", r.cachePolicyKey).
		Msg("duo> the policy of an integration is not in the policy list")
	r.Policy.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// resolveIntegrations resolves integration keys against the account's
// integration list.
func resolveIntegrations(runtime *plugin.Runtime, keys []string) ([]any, error) {
	if len(keys) == 0 {
		return []any{}, nil
	}
	integrations, err := integrationsByKey(runtime)
	if err != nil {
		return nil, err
	}
	return resolveAll(keys, integrations.get, func(in apiIntegration) (plugin.Resource, error) {
		return newMqlDuoIntegration(runtime, in)
	})
}

// adminAPIPermissions returns the Admin API permissions an integration grants,
// named as the adminapi_* settings without their prefix, in a fixed order.
// ok is false for an integration that is not an Admin API integration (the
// Admin API reports the settings as 0 for those too) and for one that reports
// none of the settings.
func adminAPIPermissions(in apiIntegration) (perms []string, ok bool) {
	if in.Type != integrationTypeAdminAPI {
		return nil, false
	}
	perms = []string{}
	for _, p := range []struct {
		name string
		v    flexBool
	}{
		{"admins", in.AdminapiAdmins},
		{"admins_read", in.AdminapiAdminsRead},
		{"allow_to_set_permissions", in.AdminapiAllowToSetPermissions},
		{"info", in.AdminapiInfo},
		{"integrations", in.AdminapiIntegrations},
		{"read_log", in.AdminapiReadLog},
		{"read_resource", in.AdminapiReadResource},
		{"settings", in.AdminapiSettings},
		{"write_resource", in.AdminapiWriteResource},
	} {
		v := p.v.Ptr()
		if v == nil {
			continue
		}
		ok = true
		if *v {
			perms = append(perms, p.name)
		}
	}
	return perms, ok
}

const integrationTypeAdminAPI = "adminapi"

func adminAPIPermissionsData(in apiIntegration) *llx.RawData {
	perms, ok := adminAPIPermissions(in)
	if !ok {
		// A typed null: the field reads null, not an empty list.
		return &llx.RawData{Type: types.Array(types.String)}
	}
	return strSliceData(perms)
}
