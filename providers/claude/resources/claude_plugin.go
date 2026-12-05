// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// The Plugins API accepts an Admin API key carrying one of these scopes.
var pluginReadScopes = []string{"read:plugins", "read:org_audit"}

// claude.organization.plugin

type mqlClaudeOrganizationPluginInternal struct {
	cacheMarketplaceID string
	cacheOwnerUserID   string
	cacheCreatorUserID string
	cacheCreatorKeyID  string
	// cacheComponents is nil when the API did not enumerate the served
	// version's components, which is a different answer from a version with
	// none.
	cacheComponents []anthropic.BetaPluginComponent
}

func (r *mqlClaudeOrganization) plugins() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	// The SDK sends the plugins beta header on its own.
	plugins, err := collectCursorPages(client.Beta.Organization.Plugins.List(
		context.Background(), anthropic.BetaOrganizationPluginListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing plugins: %w", err), endpointUnavailable, pluginReadScopes...)
	}

	res := make([]any, 0, len(plugins))
	for _, p := range plugins {
		mqlPlugin, err := CreateResource(r.MqlRuntime, "claude.organization.plugin", pluginArgs(p))
		if err != nil {
			return nil, err
		}
		ref := mqlPlugin.(*mqlClaudeOrganizationPlugin)
		ref.cacheMarketplaceID = p.MarketplaceID
		ref.cacheOwnerUserID = p.Owner.UserID
		ref.cacheCreatorUserID = p.CreatedBy.UserID
		ref.cacheCreatorKeyID = p.CreatedBy.APIKeyID
		ref.cacheComponents = pluginComponents(p)
		res = append(res, mqlPlugin)
	}
	return res, nil
}

// pluginArgs maps a plugin onto resource arguments. A member-owned plugin has
// no organization-wide installation setting, and a version that has not been
// scanned has no scan result, so those read as null rather than as an empty
// string or false.
func pluginArgs(p anthropic.BetaPlugin) map[string]*llx.RawData {
	inherited := llx.NilData
	if p.JSON.OrganizationInstallationPreferenceInherited.Valid() {
		inherited = llx.BoolData(p.OrganizationInstallationPreferenceInherited)
	}

	return map[string]*llx.RawData{
		"__id":                            llx.StringData(p.ID),
		"id":                              llx.StringData(p.ID),
		"name":                            llx.StringData(p.Name),
		"displayName":                     llx.StringData(p.DisplayName),
		"description":                     llx.StringData(p.Description),
		"manifestVersion":                 llx.StringDataPtr(nullableString(p.ManifestVersion)),
		"ownerType":                       llx.StringDataPtr(nullableString(p.Owner.Type)),
		"reach":                           llx.StringDataPtr(nullableString(string(p.Reach))),
		"installationPreference":          llx.StringDataPtr(nullableString(string(p.OrganizationInstallationPreference))),
		"installationPreferenceInherited": inherited,
		"servedVersionId":                 llx.StringDataPtr(nullableString(p.ServedVersionID)),
		"servedVersionPinned":             llx.BoolData(p.ServedVersionPinned),
		"latestVersionId":                 llx.StringDataPtr(nullableString(p.LatestVersionID)),
		"contentScanStatus":               llx.StringDataPtr(nullableString(string(p.ContentScan.Status))),
		"contentScanAssessment":           llx.StringDataPtr(nullableString(string(p.ContentScan.Assessment))),
		"contentScanReason":               llx.StringDataPtr(nullableString(p.ContentScan.Reason)),
		"createdByType":                   llx.StringDataPtr(nullableString(p.CreatedBy.Type)),
		"createdAt":                       llx.TimeDataPtr(nullableTime(p.CreatedAt)),
		"updatedAt":                       llx.TimeDataPtr(nullableTime(p.UpdatedAt)),
	}
}

// pluginComponents returns the served version's components, or nil when the
// API sent components as null.
func pluginComponents(p anthropic.BetaPlugin) []anthropic.BetaPluginComponent {
	if !p.JSON.Components.Valid() {
		return nil
	}
	if p.Components == nil {
		return []anthropic.BetaPluginComponent{}
	}
	return p.Components
}

func (r *mqlClaudeOrganizationPlugin) components() ([]any, error) {
	if r.cacheComponents == nil {
		r.Components.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res := make([]any, 0, len(r.cacheComponents))
	for _, c := range r.cacheComponents {
		mqlComponent, err := CreateResource(r.MqlRuntime, "claude.organization.plugin.component", pluginComponentArgs(r.Id.Data, c))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlComponent)
	}
	return res, nil
}

// pluginComponentArgs maps a plugin component onto resource arguments. Two
// components of different kinds may share a name, such as a skill and a
// command, so the kind is part of the key.
func pluginComponentArgs(pluginID string, c anthropic.BetaPluginComponent) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData(pluginID + "/" + string(c.Type) + "/" + c.Name),
		"name":        llx.StringData(c.Name),
		"type":        llx.StringData(string(c.Type)),
		"description": llx.StringData(c.Description),
	}
}

func (r *mqlClaudeOrganizationPlugin) marketplace() (*mqlClaudeOrganizationPluginMarketplace, error) {
	mp, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationPluginMarketplace](
		r.MqlRuntime, r.cacheMarketplaceID, (*mqlClaudeOrganization).GetPluginMarketplaces)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Marketplace.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return mp, nil
}

func (r *mqlClaudeOrganizationPlugin) owner() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheOwnerUserID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Owner.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}

func (r *mqlClaudeOrganizationPlugin) createdBy() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheCreatorUserID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.CreatedBy.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}

func (r *mqlClaudeOrganizationPlugin) createdByApiKey() (*mqlClaudeOrganizationApiKey, error) {
	key, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationApiKey](
		r.MqlRuntime, r.cacheCreatorKeyID, (*mqlClaudeOrganization).GetApiKeys)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.CreatedByApiKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return key, nil
}

// claude.organization.pluginMarketplace

type mqlClaudeOrganizationPluginMarketplaceInternal struct {
	cacheOwnerUserID string
}

func (r *mqlClaudeOrganization) pluginMarketplaces() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	marketplaces, err := collectCursorPages(client.Beta.Organization.PluginMarketplaces.List(
		context.Background(), anthropic.BetaOrganizationPluginMarketplaceListParams{Limit: anthropic.Int(1000)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing plugin marketplaces: %w", err), endpointUnavailable, pluginReadScopes...)
	}

	res := make([]any, 0, len(marketplaces))
	for _, mp := range marketplaces {
		mqlMp, err := CreateResource(r.MqlRuntime, "claude.organization.pluginMarketplace", pluginMarketplaceArgs(mp))
		if err != nil {
			return nil, err
		}
		mqlMp.(*mqlClaudeOrganizationPluginMarketplace).cacheOwnerUserID = mp.Owner.UserID
		res = append(res, mqlMp)
	}
	return res, nil
}

// pluginMarketplaceArgs maps a plugin marketplace onto resource arguments. A
// manual marketplace has never synchronized, so its sync fields read as null:
// a zero time would date its last synchronization to year 1.
func pluginMarketplaceArgs(mp anthropic.BetaPluginMarketplace) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                          llx.StringData(mp.ID),
		"id":                            llx.StringData(mp.ID),
		"name":                          llx.StringData(mp.Name),
		"source":                        llx.StringData(string(mp.Source)),
		"ownerType":                     llx.StringDataPtr(nullableString(mp.Owner.Type)),
		"defaultInstallationPreference": llx.StringDataPtr(nullableString(string(mp.DefaultInstallationPreference))),
		"syncStatus":                    llx.StringDataPtr(nullableString(string(mp.SyncStatus))),
		"lastSyncEndedAt":               llx.TimeDataPtr(nullableTime(mp.LastSyncEndedAt)),
		"lastSyncReadSha":               llx.StringDataPtr(nullableString(mp.LastSyncReadSha)),
		"createdAt":                     llx.TimeDataPtr(nullableTime(mp.CreatedAt)),
	}
}

func (r *mqlClaudeOrganizationPluginMarketplace) owner() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheOwnerUserID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Owner.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}

// plugins lists the marketplace's plugins from the organization's plugin list,
// fetched once for every marketplace.
func (r *mqlClaudeOrganizationPluginMarketplace) plugins() ([]any, error) {
	all, err := organizationList(r.MqlRuntime, func(o *mqlClaudeOrganization) *plugin.TValue[[]any] {
		return o.GetPlugins()
	})
	if err != nil {
		return nil, err
	}
	return pluginsInMarketplace(all, r.Id.Data), nil
}

func pluginsInMarketplace(all []any, marketplaceID string) []any {
	res := []any{}
	for _, item := range all {
		p, ok := item.(*mqlClaudeOrganizationPlugin)
		if ok && p.cacheMarketplaceID == marketplaceID {
			res = append(res, p)
		}
	}
	return res
}

// pluginTargetKey names the target of a share or an installation setting
// for the cache key. The organization target carries no id, and the type
// keeps a group and a member with colliding ids apart.
func pluginTargetKey(targetType, rbacGroupID, userID string) string {
	return targetType + "/" + rbacGroupID + userID
}

// claude.organization.plugin.share

type mqlClaudeOrganizationPluginShareInternal struct {
	cacheRbacGroupID string
	cacheUserID      string
}

func (r *mqlClaudeOrganizationPlugin) shares() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	shares, err := collectCursorPages(client.Beta.Organization.Plugins.Shares.List(
		context.Background(), r.Id.Data, anthropic.BetaOrganizationPluginShareListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing shares of plugin %s: %w", r.Id.Data, err), endpointUnavailable, pluginReadScopes...)
	}

	res := make([]any, 0, len(shares))
	for _, s := range shares {
		mqlShare, err := CreateResource(r.MqlRuntime, "claude.organization.plugin.share", pluginShareArgs(s))
		if err != nil {
			return nil, err
		}
		ref := mqlShare.(*mqlClaudeOrganizationPluginShare)
		ref.cacheRbacGroupID = s.Target.RBACGroupID
		ref.cacheUserID = s.Target.UserID
		res = append(res, mqlShare)
	}
	return res, nil
}

func pluginShareArgs(s anthropic.BetaPluginShare) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":       llx.StringData(s.PluginID + "/share/" + pluginTargetKey(s.Target.Type, s.Target.RBACGroupID, s.Target.UserID)),
		"targetType": llx.StringData(s.Target.Type),
		"grantedAt":  llx.TimeDataPtr(nullableTime(s.GrantedAt)),
	}
}

func (r *mqlClaudeOrganizationPluginShare) rbacGroup() (*mqlClaudeOrganizationRbacGroup, error) {
	group, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationRbacGroup](
		r.MqlRuntime, r.cacheRbacGroupID, (*mqlClaudeOrganization).GetRbacGroups)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.RbacGroup.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return group, nil
}

func (r *mqlClaudeOrganizationPluginShare) member() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheUserID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Member.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}

// claude.organization.plugin.installationSetting

type mqlClaudeOrganizationPluginInstallationSettingInternal struct {
	cacheRbacGroupID string
}

func (r *mqlClaudeOrganizationPlugin) installationSettings() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	settings, err := collectCursorPages(client.Beta.Organization.Plugins.InstallationSettings.List(
		context.Background(), r.Id.Data, anthropic.BetaOrganizationPluginInstallationSettingListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing installation settings of plugin %s: %w", r.Id.Data, err), endpointUnavailable, pluginReadScopes...)
	}

	res := make([]any, 0, len(settings))
	for _, s := range settings {
		mqlSetting, err := CreateResource(r.MqlRuntime, "claude.organization.plugin.installationSetting", pluginInstallationSettingArgs(s))
		if err != nil {
			return nil, err
		}
		mqlSetting.(*mqlClaudeOrganizationPluginInstallationSetting).cacheRbacGroupID = s.Target.RBACGroupID
		res = append(res, mqlSetting)
	}
	return res, nil
}

func pluginInstallationSettingArgs(s anthropic.BetaPluginInstallationSetting) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                   llx.StringData(s.PluginID + "/installationSetting/" + pluginTargetKey(s.Target.Type, s.Target.RBACGroupID, s.Target.UserID)),
		"targetType":             llx.StringData(s.Target.Type),
		"installationPreference": llx.StringData(string(s.InstallationPreference)),
		"createdAt":              llx.TimeDataPtr(nullableTime(s.CreatedAt)),
		"updatedAt":              llx.TimeDataPtr(nullableTime(s.UpdatedAt)),
	}
}

func (r *mqlClaudeOrganizationPluginInstallationSetting) rbacGroup() (*mqlClaudeOrganizationRbacGroup, error) {
	group, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationRbacGroup](
		r.MqlRuntime, r.cacheRbacGroupID, (*mqlClaudeOrganization).GetRbacGroups)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.RbacGroup.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return group, nil
}

// claude.organization.plugin.version

type mqlClaudeOrganizationPluginVersionInternal struct {
	cacheCreatorUserID string
	// cacheComponents is nil when the API did not enumerate the version's
	// components, which is a different answer from a version with none.
	cacheComponents []anthropic.BetaPluginComponent
}

func (r *mqlClaudeOrganizationPlugin) versions() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	versions, err := collectCursorPages(client.Beta.Organization.Plugins.Versions.List(
		context.Background(), r.Id.Data, anthropic.BetaOrganizationPluginVersionListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing versions of plugin %s: %w", r.Id.Data, err), endpointUnavailable, pluginReadScopes...)
	}

	res := make([]any, 0, len(versions))
	for _, v := range versions {
		mqlVersion, err := CreateResource(r.MqlRuntime, "claude.organization.plugin.version", pluginVersionArgs(v))
		if err != nil {
			return nil, err
		}
		ref := mqlVersion.(*mqlClaudeOrganizationPluginVersion)
		ref.cacheCreatorUserID = v.CreatedBy.UserID
		ref.cacheComponents = pluginVersionComponents(v)
		res = append(res, mqlVersion)
	}
	return res, nil
}

// pluginVersionArgs maps a plugin version onto resource arguments. A version
// that has not been scanned has no scan result, so the scan fields read as
// null rather than as an empty string.
func pluginVersionArgs(v anthropic.BetaPluginVersion) map[string]*llx.RawData {
	createdByType := llx.NilData
	if v.JSON.CreatedBy.Valid() {
		createdByType = llx.StringDataPtr(nullableString(v.CreatedBy.Type))
	}

	return map[string]*llx.RawData{
		"__id":                  llx.StringData(v.ID),
		"id":                    llx.StringData(v.ID),
		"displayName":           llx.StringDataPtr(nullableString(v.DisplayName)),
		"description":           llx.StringDataPtr(nullableString(v.Description)),
		"manifestVersion":       llx.StringDataPtr(nullableString(v.ManifestVersion)),
		"reach":                 llx.StringDataPtr(nullableString(string(v.Reach))),
		"releaseNotes":          llx.StringDataPtr(nullableString(v.ReleaseNotes)),
		"contentScanStatus":     llx.StringDataPtr(nullableString(string(v.ContentScan.Status))),
		"contentScanAssessment": llx.StringDataPtr(nullableString(string(v.ContentScan.Assessment))),
		"contentScanReason":     llx.StringDataPtr(nullableString(v.ContentScan.Reason)),
		"createdByType":         createdByType,
		"createdAt":             llx.TimeDataPtr(nullableTime(v.CreatedAt)),
	}
}

// pluginVersionComponents returns the version's components, or nil when the
// API sent components as null.
func pluginVersionComponents(v anthropic.BetaPluginVersion) []anthropic.BetaPluginComponent {
	if !v.JSON.Components.Valid() {
		return nil
	}
	if v.Components == nil {
		return []anthropic.BetaPluginComponent{}
	}
	return v.Components
}

// components lists the version's components. They are keyed under the
// version, since the same component appears in many versions of a plugin
// and may differ between them.
func (r *mqlClaudeOrganizationPluginVersion) components() ([]any, error) {
	if r.cacheComponents == nil {
		r.Components.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res := make([]any, 0, len(r.cacheComponents))
	for _, c := range r.cacheComponents {
		mqlComponent, err := CreateResource(r.MqlRuntime, "claude.organization.plugin.component", pluginComponentArgs(r.Id.Data, c))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlComponent)
	}
	return res, nil
}

func (r *mqlClaudeOrganizationPluginVersion) createdBy() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheCreatorUserID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.CreatedBy.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}
