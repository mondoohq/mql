// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/claude/connection"
	"go.mondoo.com/mql/types"
)

// lookupWorkspace returns the organization workspace carrying the given id.
func lookupWorkspace(runtime *plugin.Runtime, id string) (*mqlClaudeOrganizationWorkspace, bool, error) {
	return lookupOrganizationChild[*mqlClaudeOrganizationWorkspace](runtime, id, (*mqlClaudeOrganization).GetWorkspaces)
}

// lookupMember returns the organization member carrying the given id.
func lookupMember(runtime *plugin.Runtime, id string) (*mqlClaudeOrganizationMember, bool, error) {
	return lookupOrganizationChild[*mqlClaudeOrganizationMember](runtime, id, (*mqlClaudeOrganization).GetMembers)
}

// claude.organization

// workspaceArgs maps an organization workspace onto resource arguments.
func workspaceArgs(w connection.AdminWorkspace) (map[string]*llx.RawData, error) {
	createdAt, err := parseTime(w.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("parsing workspace createdAt: %w", err)
	}

	// A live workspace has no archive date at all. Reporting the zero time
	// would date every active workspace to year 1 and make it read as the
	// oldest archived workspace in the organization.
	var archivedAt *time.Time
	if w.ArchivedAt != nil && *w.ArchivedAt != "" {
		parsed, err := parseTime(*w.ArchivedAt)
		if err != nil {
			return nil, fmt.Errorf("parsing workspace archivedAt: %w", err)
		}
		archivedAt = &parsed
	}

	var workspaceGeo, defaultInferenceGeo string
	var allowedInferenceGeos []any
	if w.DataResidency != nil {
		workspaceGeo = w.DataResidency.WorkspaceGeo
		defaultInferenceGeo = w.DataResidency.DefaultInferenceGeo
		allowedInferenceGeos = toInterfaceSlice(w.DataResidency.AllowedInferenceGeos)
	}
	if allowedInferenceGeos == nil {
		allowedInferenceGeos = []any{}
	}

	return map[string]*llx.RawData{
		"__id":         llx.StringData(w.ID),
		"id":           llx.StringData(w.ID),
		"name":         llx.StringData(w.Name),
		"displayColor": llx.StringData(w.DisplayColor),
		"createdAt":    llx.TimeDataPtr(nullableTime(createdAt)),
		"archivedAt":   llx.TimeDataPtr(archivedAt),
		// A workspace on Anthropic-managed encryption has no key at all,
		// which has to read as null. An empty string would make
		// "every workspace has a customer-managed key" look satisfiable by
		// a workspace that has none.
		"externalKeyId":        llx.StringDataPtr(w.ExternalKeyID),
		"compartmentId":        llx.StringDataPtr(nullableString(w.CompartmentID)),
		"tags":                 llx.MapData(toInterfaceMap(w.Tags), types.String),
		"workspaceGeo":         llx.StringData(workspaceGeo),
		"defaultInferenceGeo":  llx.StringData(defaultInferenceGeo),
		"allowedInferenceGeos": llx.ArrayData(allowedInferenceGeos, types.String),
	}, nil
}

func (r *mqlClaudeOrganization) workspaces() ([]any, error) {
	admin, err := requireAdmin(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	workspaces, err := admin.ListWorkspaces(context.Background())
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(workspaces))
	for _, w := range workspaces {
		args, err := workspaceArgs(w)
		if err != nil {
			return nil, err
		}

		mqlWs, err := CreateResource(r.MqlRuntime, "claude.organization.workspace", args)
		if err != nil {
			return nil, err
		}
		mqlWs.(*mqlClaudeOrganizationWorkspace).cacheUserProfileID = w.UserProfileID
		res = append(res, mqlWs)
	}

	return res, nil
}

func (r *mqlClaudeOrganization) members() ([]any, error) {
	admin, err := requireAdmin(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	users, err := admin.ListUsers(context.Background())
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(users))
	for _, u := range users {
		addedAt, err := parseTime(u.AddedAt)
		if err != nil {
			return nil, fmt.Errorf("parsing member addedAt: %w", err)
		}

		mqlMember, err := CreateResource(r.MqlRuntime, "claude.organization.member", map[string]*llx.RawData{
			"__id":    llx.StringData(u.ID),
			"id":      llx.StringData(u.ID),
			"name":    llx.StringData(u.Name),
			"email":   llx.StringData(u.Email),
			"role":    llx.StringData(u.Role),
			"addedAt": llx.TimeDataPtr(nullableTime(addedAt)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlMember)
	}

	return res, nil
}

func (r *mqlClaudeOrganization) invites() ([]any, error) {
	admin, err := requireAdmin(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	invites, err := admin.ListInvites(context.Background())
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(invites))
	for _, inv := range invites {
		invitedAt, err := parseTime(inv.InvitedAt)
		if err != nil {
			return nil, fmt.Errorf("parsing invite invitedAt: %w", err)
		}
		expiresAt, err := parseTime(inv.ExpiresAt)
		if err != nil {
			return nil, fmt.Errorf("parsing invite expiresAt: %w", err)
		}
		acceptedAt, err := parseTime(inv.AcceptedAt)
		if err != nil {
			return nil, fmt.Errorf("parsing invite acceptedAt: %w", err)
		}

		mqlInvite, err := CreateResource(r.MqlRuntime, "claude.organization.invite", map[string]*llx.RawData{
			"__id":       llx.StringData(inv.ID),
			"id":         llx.StringData(inv.ID),
			"email":      llx.StringData(inv.Email),
			"role":       llx.StringData(inv.Role),
			"status":     llx.StringData(inv.Status),
			"invitedAt":  llx.TimeDataPtr(nullableTime(invitedAt)),
			"expiresAt":  llx.TimeDataPtr(nullableTime(expiresAt)),
			"acceptedAt": llx.TimeDataPtr(nullableTime(acceptedAt)),
		})
		if err != nil {
			return nil, err
		}
		mqlInvite.(*mqlClaudeOrganizationInvite).cacheRbacGroupIDs = inv.RBACGroupIDs
		res = append(res, mqlInvite)
	}

	return res, nil
}

type mqlClaudeOrganizationInviteInternal struct {
	cacheRbacGroupIDs []string
}

// rbacGroups resolves the invite's group ids against the organization's group
// list, fetched once for every invite.
func (r *mqlClaudeOrganizationInvite) rbacGroups() ([]any, error) {
	return organizationChildrenByID[*mqlClaudeOrganizationRbacGroup](r.MqlRuntime, r.cacheRbacGroupIDs, (*mqlClaudeOrganization).GetRbacGroups)
}

// organizationChildrenByID resolves ids against one of the organization's
// lists, in the order given. An id the list does not hold is skipped, as for
// a group deleted after it was recorded.
func organizationChildrenByID[T identifiedResource](runtime *plugin.Runtime, ids []string, get func(*mqlClaudeOrganization) *plugin.TValue[[]any]) ([]any, error) {
	res := []any{}
	if len(ids) == 0 {
		return res, nil
	}
	all, err := organizationList(runtime, get)
	if err != nil {
		return nil, err
	}
	for _, id := range ids {
		if item, ok := findByID[T](all, id); ok {
			res = append(res, item)
		}
	}
	return res, nil
}

type mqlClaudeOrganizationApiKeyInternal struct {
	cacheWorkspaceID               *string
	cacheCreatedByID               string
	cachePrincipalUserID           string
	cachePrincipalServiceAccountID string
}

func (r *mqlClaudeOrganization) apiKeys() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	// The list leaves out Admin API keys unless asked for them by type.
	// Asking for every type by name would in turn leave out any type
	// Anthropic adds later, so the default list is read first and the
	// admin keys second.
	keys, err := listAPIKeys(client, anthropic.BetaOrganizationAPIKeyListParams{})
	if err != nil {
		return nil, err
	}
	adminKeys, err := listAPIKeys(client, anthropic.BetaOrganizationAPIKeyListParams{
		KeyTypes: []anthropic.BetaAPIKeyType{anthropic.BetaAPIKeyTypeLegacyAdmin},
	})
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(keys)+len(adminKeys))
	for _, k := range mergeAPIKeys(keys, adminKeys) {
		mqlKey, err := CreateResource(r.MqlRuntime, "claude.organization.apiKey", apiKeyArgs(k))
		if err != nil {
			return nil, err
		}

		apiKey := mqlKey.(*mqlClaudeOrganizationApiKey)
		apiKey.cacheWorkspaceID = nullableString(k.Scope.WorkspaceID)
		apiKey.cacheCreatedByID = k.CreatedBy.ID
		apiKey.cachePrincipalUserID = k.Principal.UserID
		apiKey.cachePrincipalServiceAccountID = k.Principal.ServiceAccountID

		res = append(res, mqlKey)
	}

	return res, nil
}

func listAPIKeys(client *anthropic.Client, params anthropic.BetaOrganizationAPIKeyListParams) ([]anthropic.BetaAPIKey, error) {
	pager := client.Beta.Organization.APIKeys.ListAutoPaging(context.Background(), params)
	var keys []anthropic.BetaAPIKey
	for pager.Next() {
		keys = append(keys, pager.Current())
	}
	if err := pager.Err(); err != nil {
		return nil, fmt.Errorf("listing api keys: %w", err)
	}
	return keys, nil
}

// mergeAPIKeys appends the keys of extra that lists does not already hold,
// so a key both lists return is reported once.
func mergeAPIKeys(list, extra []anthropic.BetaAPIKey) []anthropic.BetaAPIKey {
	seen := make(map[string]struct{}, len(list))
	for _, k := range list {
		seen[k.ID] = struct{}{}
	}
	for _, k := range extra {
		if _, ok := seen[k.ID]; ok {
			continue
		}
		seen[k.ID] = struct{}{}
		list = append(list, k)
	}
	return list
}

// apiKeyArgs maps an organization API key onto resource arguments.
func apiKeyArgs(k anthropic.BetaAPIKey) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData(k.ID),
		"id":        llx.StringData(k.ID),
		"name":      llx.StringData(k.Name),
		"status":    llx.StringData(string(k.Status)),
		"keyType":   llx.StringDataPtr(nullableString(string(k.KeyType))),
		"createdAt": llx.TimeDataPtr(nullableTime(k.CreatedAt)),
		// A key that never expires reports no expiry at all. The zero time
		// would date it to year 1, which an expiry check reads as long
		// expired.
		"expiresAt":      llx.TimeDataPtr(nullableTime(k.ExpiresAt)),
		"partialKeyHint": llx.StringData(k.PartialKeyHint),
		"principalType":  llx.StringDataPtr(nullableString(k.Principal.Type)),
		"scopeType":      llx.StringDataPtr(nullableString(k.Scope.Type)),
	}
}

func (r *mqlClaudeOrganizationApiKey) principalUser() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cachePrincipalUserID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.PrincipalUser.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}

func (r *mqlClaudeOrganizationApiKey) principalServiceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	sa, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationServiceAccount](
		r.MqlRuntime, r.cachePrincipalServiceAccountID,
		(*mqlClaudeOrganization).GetServiceAccounts)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.PrincipalServiceAccount.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return sa, nil
}

func (r *mqlClaudeOrganizationApiKey) createdBy() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheCreatedByID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.CreatedBy.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}

func (r *mqlClaudeOrganizationApiKey) workspace() (*mqlClaudeOrganizationWorkspace, error) {
	var workspaceID string
	if r.cacheWorkspaceID != nil {
		workspaceID = *r.cacheWorkspaceID
	}

	ws, ok, err := lookupWorkspace(r.MqlRuntime, workspaceID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Workspace.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return ws, nil
}

// claude.organization.rateLimit

func (r *mqlClaudeOrganization) rateLimits() ([]any, error) {
	admin, err := requireAdmin(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	limits, err := admin.ListRateLimits(context.Background())
	if err != nil {
		return nil, err
	}

	return convertRateLimits(r.MqlRuntime, limits, "org")
}

func convertRateLimits(runtime *plugin.Runtime, limits []connection.AdminRateLimit, prefix string) ([]any, error) {
	res := make([]any, 0, len(limits))
	for _, l := range limits {
		models := make([]any, len(l.Models))
		for j, m := range l.Models {
			models[j] = m
		}

		mqlLimit, err := CreateResource(runtime, "claude.organization.rateLimit", map[string]*llx.RawData{
			"__id":                  llx.StringData(prefix + "/ratelimit/" + l.GroupType),
			"groupType":             llx.StringData(l.GroupType),
			"models":                llx.ArrayData(models, types.String),
			"requestsPerMinute":     llx.IntData(l.LimitValue("requests_per_minute")),
			"inputTokensPerMinute":  llx.IntData(l.LimitValue("input_tokens_per_minute_cache_aware")),
			"outputTokensPerMinute": llx.IntData(l.LimitValue("output_tokens_per_minute")),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlLimit)
	}
	return res, nil
}

// claude.organization.workspace members and rate limits

type mqlClaudeOrganizationWorkspaceInternal struct {
	cacheUserProfileID string
}

func (r *mqlClaudeOrganizationWorkspace) userProfile() (*mqlClaudeUserProfile, error) {
	profile, ok, err := lookupUserProfile(r.MqlRuntime, r.cacheUserProfileID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.UserProfile.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return profile, nil
}

// claude.organization.workspace inference data privacy

type mqlClaudeOrganizationInternal struct {
	privacyLock   sync.Mutex
	privacyLoaded atomic.Bool
	privacy       map[string]anthropic.BetaInferenceDataPrivacy
	privacyErr    error
}

// workspacePrivacy reads the inference data privacy settings of every
// workspace in one list call per organization. The API returns them only to
// requests carrying the efs-2026-10-01 beta value, which the workspace list
// behind the other workspace fields does not send. A failed read is kept, so
// the fields of every workspace report it without listing again.
func (r *mqlClaudeOrganization) workspacePrivacy() (map[string]anthropic.BetaInferenceDataPrivacy, error) {
	if r.privacyLoaded.Load() {
		return r.privacy, nil
	}
	r.privacyLock.Lock()
	defer r.privacyLock.Unlock()
	if r.privacyLoaded.Load() || r.privacyErr != nil {
		return r.privacy, r.privacyErr
	}

	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		r.privacyErr = err
		return nil, err
	}
	pager := client.Beta.Organization.Workspaces.ListAutoPaging(context.Background(),
		anthropic.BetaOrganizationWorkspaceListParams{
			IncludeArchived: anthropic.Bool(true),
			Limit:           anthropic.Int(100),
			Betas:           []anthropic.AnthropicBeta{anthropic.AnthropicBetaEfs2026_10_01},
		})
	privacy := map[string]anthropic.BetaInferenceDataPrivacy{}
	for pager.Next() {
		ws := pager.Current()
		privacy[ws.ID] = ws.InferenceDataPrivacy
	}
	if err := pager.Err(); err != nil {
		r.privacyErr = classifyAdminError(fmt.Errorf("listing workspace data privacy settings: %w", err), endpointUnavailable)
		return nil, r.privacyErr
	}

	r.privacy = privacy
	r.privacyLoaded.Store(true)
	return privacy, nil
}

// workspacePrivacySettings maps one workspace's inference data privacy
// settings onto its fields. A setting the API omitted, because the
// organization is not enabled for it, comes back nil and reads as null.
func workspacePrivacySettings(p anthropic.BetaInferenceDataPrivacy) (humanReview *bool, safeguardsStorage, transcriptsStorage *string) {
	if enabled, ok := enabledDisabled(string(p.HumanReview.Type)); ok {
		humanReview = &enabled
	}
	return humanReview, nullableString(p.SafeguardsStorage.Type), nullableString(p.TranscriptsStorage.Type)
}

func (r *mqlClaudeOrganizationWorkspace) privacySettings() (humanReview *bool, safeguardsStorage, transcriptsStorage *string, err error) {
	res, err := CreateResource(r.MqlRuntime, "claude.organization", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, nil, err
	}
	all, err := res.(*mqlClaudeOrganization).workspacePrivacy()
	if err != nil {
		return nil, nil, nil, err
	}
	humanReview, safeguardsStorage, transcriptsStorage = workspacePrivacySettings(all[r.Id.Data])
	return humanReview, safeguardsStorage, transcriptsStorage, nil
}

func (r *mqlClaudeOrganizationWorkspace) humanReviewEnabled() (bool, error) {
	humanReview, _, _, err := r.privacySettings()
	if err != nil {
		return false, err
	}
	if humanReview == nil {
		r.HumanReviewEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *humanReview, nil
}

func (r *mqlClaudeOrganizationWorkspace) safeguardsStorageType() (string, error) {
	_, storage, _, err := r.privacySettings()
	if err != nil {
		return "", err
	}
	if storage == nil {
		r.SafeguardsStorageType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *storage, nil
}

func (r *mqlClaudeOrganizationWorkspace) transcriptsStorageType() (string, error) {
	_, _, storage, err := r.privacySettings()
	if err != nil {
		return "", err
	}
	if storage == nil {
		r.TranscriptsStorageType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *storage, nil
}

type mqlClaudeOrganizationWorkspaceMemberInternal struct {
	cacheUserID      string
	cacheWorkspaceID string
}

func (r *mqlClaudeOrganizationWorkspaceMember) user() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheUserID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.User.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}

func (r *mqlClaudeOrganizationWorkspaceMember) workspace() (*mqlClaudeOrganizationWorkspace, error) {
	ws, ok, err := lookupWorkspace(r.MqlRuntime, r.cacheWorkspaceID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Workspace.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return ws, nil
}

func (r *mqlClaudeOrganizationWorkspace) members() ([]any, error) {
	admin, err := requireAdmin(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	wsID := r.GetId().Data
	members, err := admin.ListWorkspaceMembers(context.Background(), wsID)
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(members))
	for _, m := range members {
		mqlMember, err := CreateResource(r.MqlRuntime, "claude.organization.workspace.member", map[string]*llx.RawData{
			"__id":          llx.StringData(m.WorkspaceID + "/" + m.UserID),
			"workspaceRole": llx.StringData(m.WorkspaceRole),
		})
		if err != nil {
			return nil, err
		}

		wsMember := mqlMember.(*mqlClaudeOrganizationWorkspaceMember)
		wsMember.cacheUserID = m.UserID
		wsMember.cacheWorkspaceID = m.WorkspaceID

		res = append(res, mqlMember)
	}

	return res, nil
}

func (r *mqlClaudeOrganizationWorkspace) rateLimits() ([]any, error) {
	admin, err := requireAdmin(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	wsID := r.GetId().Data
	limits, err := admin.ListWorkspaceRateLimits(context.Background(), wsID)
	if err != nil {
		return nil, err
	}

	return convertRateLimits(r.MqlRuntime, limits, "ws/"+wsID)
}

// claude.organization.usageEntry

type mqlClaudeOrganizationUsageEntryInternal struct {
	cacheWorkspaceID      string
	cacheAPIKeyID         string
	cacheAccountID        string
	cacheServiceAccountID string
}

func (r *mqlClaudeOrganizationUsageEntry) apiKey() (*mqlClaudeOrganizationApiKey, error) {
	key, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationApiKey](
		r.MqlRuntime, r.cacheAPIKeyID, (*mqlClaudeOrganization).GetApiKeys)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.ApiKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return key, nil
}

func (r *mqlClaudeOrganizationUsageEntry) user() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheAccountID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.User.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}

func (r *mqlClaudeOrganizationUsageEntry) serviceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	sa, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationServiceAccount](
		r.MqlRuntime, r.cacheServiceAccountID, (*mqlClaudeOrganization).GetServiceAccounts)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.ServiceAccount.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return sa, nil
}

// organizationUsageFor returns the organization's usage report entries whose
// caller, as picked by callerID, is id. It reads the organization's cached
// report, so every key, member and service account shares one report fetch.
func organizationUsageFor(runtime *plugin.Runtime, id string, callerID func(*mqlClaudeOrganizationUsageEntry) string) ([]any, error) {
	res, err := CreateResource(runtime, "claude.organization", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	report := res.(*mqlClaudeOrganization).GetUsageReport()
	if report.Error != nil {
		return nil, report.Error
	}
	return usageEntriesFor(report.Data, id, callerID), nil
}

// usageEntriesFor filters usage report entries down to those whose caller, as
// picked by callerID, is id. An empty id matches nothing, so usage without a
// key, member or service account is never attributed to one.
func usageEntriesFor(entries []any, id string, callerID func(*mqlClaudeOrganizationUsageEntry) string) []any {
	res := []any{}
	if id == "" {
		return res
	}
	for _, e := range entries {
		entry, ok := e.(*mqlClaudeOrganizationUsageEntry)
		if ok && callerID(entry) == id {
			res = append(res, entry)
		}
	}
	return res
}

func (r *mqlClaudeOrganizationApiKey) usageReport() ([]any, error) {
	return organizationUsageFor(r.MqlRuntime, r.Id.Data,
		func(e *mqlClaudeOrganizationUsageEntry) string { return e.cacheAPIKeyID })
}

func (r *mqlClaudeOrganizationMember) usageReport() ([]any, error) {
	return organizationUsageFor(r.MqlRuntime, r.Id.Data,
		func(e *mqlClaudeOrganizationUsageEntry) string { return e.cacheAccountID })
}

func (r *mqlClaudeOrganizationServiceAccount) usageReport() ([]any, error) {
	return organizationUsageFor(r.MqlRuntime, r.Id.Data,
		func(e *mqlClaudeOrganizationUsageEntry) string { return e.cacheServiceAccountID })
}

func (r *mqlClaudeOrganizationUsageEntry) workspace() (*mqlClaudeOrganizationWorkspace, error) {
	ws, ok, err := lookupWorkspace(r.MqlRuntime, r.cacheWorkspaceID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Workspace.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return ws, nil
}

func (r *mqlClaudeOrganization) usageReport() ([]any, error) {
	admin, err := requireAdmin(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	buckets, err := admin.ListUsageReport(context.Background())
	if err != nil {
		return nil, err
	}

	var res []any
	for _, b := range buckets {
		startingAt, err := parseTime(b.StartingAt)
		if err != nil {
			return nil, fmt.Errorf("parsing usage startingAt: %w", err)
		}
		endingAt, err := parseTime(b.EndingAt)
		if err != nil {
			return nil, fmt.Errorf("parsing usage endingAt: %w", err)
		}

		for _, result := range b.Results {
			mqlEntry, err := CreateResource(r.MqlRuntime, "claude.organization.usageEntry", map[string]*llx.RawData{
				"__id":                       llx.StringData(usageEntryID(b.StartingAt, result)),
				"startingAt":                 llx.TimeDataPtr(nullableTime(startingAt)),
				"endingAt":                   llx.TimeDataPtr(nullableTime(endingAt)),
				"model":                      llx.StringData(result.Model),
				"serviceTier":                llx.StringData(result.ServiceTier),
				"uncachedInputTokens":        llx.IntData(result.UncachedInputTokens),
				"cacheReadInputTokens":       llx.IntData(result.CacheReadInputTokens),
				"cacheCreation5mInputTokens": llx.IntData(result.CacheCreation.Ephemeral5mInputTokens),
				"cacheCreation1hInputTokens": llx.IntData(result.CacheCreation.Ephemeral1hInputTokens),
				"outputTokens":               llx.IntData(result.OutputTokens),
				"webSearchRequests":          llx.IntData(result.ServerToolUse.WebSearchRequests),
				"contextWindow":              llx.StringData(result.ContextWindow),
				"inferenceGeo":               llx.StringData(result.InferenceGeo),
				"speed":                      llx.StringData(result.Speed),
			})
			if err != nil {
				return nil, err
			}

			entry := mqlEntry.(*mqlClaudeOrganizationUsageEntry)
			entry.cacheWorkspaceID = result.WorkspaceID
			entry.cacheAPIKeyID = result.APIKeyID
			entry.cacheAccountID = result.AccountID
			entry.cacheServiceAccountID = result.ServiceAccountID

			res = append(res, mqlEntry)
		}
	}

	return res, nil
}

// usageEntryID keys a usage report row. The report is grouped by every
// dimension below, so together they identify a row within a bucket. A null
// dimension reads as the empty string, which no real id equals.
func usageEntryID(startingAt string, result connection.AdminUsageResult) string {
	return "usage/" + startingAt + "/" + result.WorkspaceID + "/" + result.Model + "/" + result.ServiceTier +
		"/" + result.APIKeyID + "/" + result.AccountID + "/" + result.ServiceAccountID +
		"/" + result.ContextWindow + "/" + result.InferenceGeo + "/" + result.Speed
}

// claude.organization.costEntry

type mqlClaudeOrganizationCostEntryInternal struct {
	cacheWorkspaceID string
}

func (r *mqlClaudeOrganizationCostEntry) workspace() (*mqlClaudeOrganizationWorkspace, error) {
	ws, ok, err := lookupWorkspace(r.MqlRuntime, r.cacheWorkspaceID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Workspace.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return ws, nil
}

func (r *mqlClaudeOrganization) costReport() ([]any, error) {
	admin, err := requireAdmin(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	buckets, err := admin.ListCostReport(context.Background())
	if err != nil {
		return nil, err
	}

	var res []any
	for _, b := range buckets {
		startingAt, err := parseTime(b.StartingAt)
		if err != nil {
			return nil, fmt.Errorf("parsing cost startingAt: %w", err)
		}
		endingAt, err := parseTime(b.EndingAt)
		if err != nil {
			return nil, fmt.Errorf("parsing cost endingAt: %w", err)
		}

		for _, result := range b.Results {
			mqlEntry, err := CreateResource(r.MqlRuntime, "claude.organization.costEntry", map[string]*llx.RawData{
				"__id":          llx.StringData(costEntryID(b.StartingAt, result)),
				"startingAt":    llx.TimeDataPtr(nullableTime(startingAt)),
				"endingAt":      llx.TimeDataPtr(nullableTime(endingAt)),
				"amount":        llx.StringData(result.Amount),
				"currency":      llx.StringData(result.Currency),
				"costType":      llx.StringData(result.CostType),
				"model":         llx.StringData(result.Model),
				"description":   llx.StringData(result.Description),
				"tokenType":     llx.StringData(result.TokenType),
				"serviceTier":   llx.StringData(result.ServiceTier),
				"contextWindow": llx.StringData(result.ContextWindow),
				"speed":         llx.StringData(result.Speed),
			})
			if err != nil {
				return nil, err
			}

			mqlEntry.(*mqlClaudeOrganizationCostEntry).cacheWorkspaceID = result.WorkspaceID

			res = append(res, mqlEntry)
		}
	}

	return res, nil
}

// costEntryID keys a cost report row. The report is grouped by workspace and
// description; one model and cost type yields several rows (one per token
// type, service tier, context window and speed), so those are part of the id
// too, in case two rows share a description. A null dimension reads as the
// empty string, which no real value equals.
func costEntryID(startingAt string, result connection.AdminCostResult) string {
	return "cost/" + startingAt + "/" + result.WorkspaceID + "/" + result.Description +
		"/" + result.TokenType + "/" + result.ServiceTier + "/" + result.ContextWindow + "/" + result.Speed
}

// claude.organization.activity

func (r *mqlClaudeOrganization) activities() ([]any, error) {
	admin, err := requireAdmin(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	activities, err := admin.ListActivities(context.Background())
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(activities))
	for _, a := range activities {
		args, err := activityArgs(a)
		if err != nil {
			return nil, err
		}

		mqlActivity, err := CreateResource(r.MqlRuntime, "claude.organization.activity", args)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlActivity)
	}

	return res, nil
}

// activityArgs maps a compliance activity onto resource arguments. Each actor
// variant defines a different subset of the union, so a field the variant does
// not carry reads as null rather than as the empty string, which would be a
// measurement the API never made. actorEmail and actorId are the exception,
// for the reason given below.
func activityArgs(a connection.AdminActivity) (map[string]*llx.RawData, error) {
	createdAt, err := parseTime(a.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("parsing activity createdAt: %w", err)
	}

	return map[string]*llx.RawData{
		"__id":      llx.StringData(a.ID),
		"id":        llx.StringData(a.ID),
		"type":      llx.StringData(a.Type),
		"actorType": llx.StringDataPtr(nullableString(a.Actor.Type)),
		// actorEmail and actorId shipped at 13.0.0 reporting a concrete
		// string, so they keep doing that. Turning an absent value into null
		// here would be the fail-open direction: a null operand of && or ||
		// is falsy (ADR 040 part 4), so a shipped assertion that used to fail
		// could start passing. actorType is the field that says why an email
		// is empty.
		"actorEmail":           llx.StringData(a.Actor.Email),
		"actorId":              llx.StringData(a.Actor.ID),
		"unauthenticatedEmail": llx.StringDataPtr(nullableString(a.Actor.UnauthenticatedEmail)),
		"ipAddress":            llx.StringDataPtr(nullableString(a.Actor.IPAddress)),
		"userAgent":            llx.StringDataPtr(nullableString(a.Actor.UserAgent)),
		"apiKeyId":             llx.StringDataPtr(nullableString(a.Actor.APIKeyID)),
		"adminApiKeyId":        llx.StringDataPtr(nullableString(a.Actor.AdminAPIKeyID)),
		"directoryId":          llx.StringDataPtr(nullableString(a.Actor.DirectoryID)),
		"idpConnectionType":    llx.StringDataPtr(nullableString(a.Actor.IdpConnectionType)),
		"workosEventId":        llx.StringDataPtr(nullableString(a.Actor.WorkosEventID)),
		"createdAt":            llx.TimeDataPtr(nullableTime(createdAt)),
	}, nil
}

// apiKey resolves the organization API key behind an api_actor activity. The
// feed is retained far longer than the keys it names, so a key that has since
// been deleted resolves to nothing and leaves apiKeyId as the only record of
// which credential acted.
func (r *mqlClaudeOrganizationActivity) apiKey() (*mqlClaudeOrganizationApiKey, error) {
	key, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationApiKey](
		r.MqlRuntime, r.ApiKeyId.Data, (*mqlClaudeOrganization).GetApiKeys)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.ApiKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return key, nil
}

// claude.organization.webhook

// webhooks lists the organization's webhook endpoints. Anthropic turns the
// API on per organization and answers 404 until it is, so a 404 means the
// question does not apply to this organization. The response never carries
// an endpoint's signing secret.
func (r *mqlClaudeOrganization) webhooks() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	pager := client.Beta.Organization.Webhooks.ListAutoPaging(
		context.Background(), anthropic.BetaOrganizationWebhookListParams{Limit: anthropic.Int(100)})

	res := []any{}
	for pager.Next() {
		mqlHook, err := CreateResource(r.MqlRuntime, "claude.organization.webhook", webhookArgs(pager.Current()))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlHook)
	}
	if err := pager.Err(); err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing organization webhooks: %w", err), endpointUnavailable)
	}
	return res, nil
}

// webhookArgs maps an organization webhook endpoint onto resource arguments.
// The API sends an empty string for an absent name, description and
// disabled reason; those read as null.
func webhookArgs(w anthropic.BetaOrganizationWebhookEndpoint) map[string]*llx.RawData {
	events := make([]any, 0, len(w.EnabledEvents))
	for _, e := range w.EnabledEvents {
		events = append(events, e)
	}
	host, scheme, origin := webhookURLParts(w.URL)
	return map[string]*llx.RawData{
		"__id":           llx.StringData(w.ID),
		"id":             llx.StringData(w.ID),
		"name":           llx.StringDataPtr(nullableString(w.Name)),
		"description":    llx.StringDataPtr(nullableString(w.Description)),
		"url":            llx.StringDataPtr(nullableString(origin)),
		"urlHost":        llx.StringDataPtr(nullableString(host)),
		"urlScheme":      llx.StringDataPtr(nullableString(scheme)),
		"enabledEvents":  llx.ArrayData(events, types.String),
		"state":          llx.StringDataPtr(nullableString(string(w.State))),
		"disabledReason": llx.StringDataPtr(nullableString(w.DisabledReason)),
		"createdAt":      llx.TimeDataPtr(nullableTime(w.CreatedAt)),
		"updatedAt":      llx.TimeDataPtr(nullableTime(w.UpdatedAt)),
	}
}

// webhookURLParts splits a delivery URL into its lowercased host name and
// scheme, and the scheme://host[:port] origin the deprecated url field
// reports. Path, query, fragment and userinfo are dropped, since a webhook
// URL can carry its secret in any of them. A value that does not parse as an
// absolute URL yields empty parts.
func webhookURLParts(raw string) (host, scheme, origin string) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return "", "", ""
	}
	scheme = strings.ToLower(u.Scheme)
	return strings.ToLower(u.Hostname()), scheme, scheme + "://" + strings.ToLower(u.Host)
}
