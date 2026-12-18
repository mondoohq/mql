// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	ldapi "github.com/launchdarkly/api-client-go/v27"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// --- members ---

type mqlLaunchdarklyMemberInternal struct {
	// cacheCustomRoles holds the IDs or keys of the member's custom roles.
	cacheCustomRoles []string
	// cacheTeamKeys holds the keys of the teams the member belongs to.
	cacheTeamKeys []string
}

func newMembers(runtime *plugin.Runtime, members []ldapi.Member) ([]any, error) {
	res := make([]any, 0, len(members))
	for i := range members {
		m, err := newMember(runtime, &members[i])
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

func newMember(runtime *plugin.Runtime, m *ldapi.Member) (*mqlLaunchdarklyMember, error) {
	res, err := CreateResource(runtime, "launchdarkly.member", map[string]*llx.RawData{
		"__id":           llx.StringData("launchdarkly.member/" + m.Id),
		"id":             llx.StringData(m.Id),
		"email":          llx.StringData(m.Email),
		"firstName":      llx.StringDataPtr(m.FirstName),
		"lastName":       llx.StringDataPtr(m.LastName),
		"role":           llx.StringData(m.Role),
		"roleAttributes": llx.MapData(roleAttributes(m.RoleAttributes), types.Array(types.String)),
		"mfa":            llx.StringData(m.Mfa),
		"mfaEnabled":     llx.BoolData(mfaEnabled(m.Mfa)),
		"mfaEnforced":    llx.BoolDataPtr(m.MfaEnforced),
		"pendingInvite":  llx.BoolData(m.PendingInvite),
		"verified":       llx.BoolData(m.Verified),
		"hasPassword":    llx.BoolDataPtr(m.HasPassword),
		"oauthProviders": llx.ArrayData(strSlice(m.OauthProviders), types.String),
		"lastSeenAt":     llx.TimeDataPtr(msTime(m.LastSeen)),
		"createdAt":      llx.TimeDataPtr(msTime(m.CreationDate)),
	})
	if err != nil {
		return nil, err
	}
	member := res.(*mqlLaunchdarklyMember)
	member.cacheCustomRoles = m.CustomRoles
	member.cacheTeamKeys = memberTeamKeys(m.Teams)
	return member, nil
}

// mfaEnabled reports whether a member's MFA status means MFA is on.
// LaunchDarkly reports "enabled" for a member who set it up; anything else,
// "disabled" or a pending reset, is off.
func mfaEnabled(mfa string) bool {
	return strings.EqualFold(strings.TrimSpace(mfa), "enabled")
}

func memberTeamKeys(teams []ldapi.MemberTeamSummaryRep) []string {
	keys := make([]string, 0, len(teams))
	for _, t := range teams {
		keys = append(keys, t.Key)
	}
	return keys
}

func (r *mqlLaunchdarklyMember) customRoles() ([]any, error) {
	return customRolesByRef(r.MqlRuntime, r.cacheCustomRoles)
}

func (r *mqlLaunchdarklyMember) teams() ([]any, error) {
	if len(r.cacheTeamKeys) == 0 {
		return []any{}, nil
	}
	acc, err := account(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := acc.GetTeams()
	if all.Error != nil {
		return nil, all.Error
	}
	want := make(map[string]struct{}, len(r.cacheTeamKeys))
	for _, k := range r.cacheTeamKeys {
		want[k] = struct{}{}
	}
	res := []any{}
	for _, t := range all.Data {
		team := t.(*mqlLaunchdarklyTeam)
		if _, ok := want[team.Key.Data]; ok {
			res = append(res, team)
		}
	}
	return res, nil
}

// memberByID returns the account member with the given ID, or nil when the
// account does not list one.
func memberByID(runtime *plugin.Runtime, id string) (*mqlLaunchdarklyMember, error) {
	return lookup(runtime, id, "membersByID", (*mqlLaunchdarkly).GetMembers,
		func(m *mqlLaunchdarklyMember) []string { return []string{m.Id.Data} })
}

// memberByEmail returns the account member with the given email address,
// compared without case, or nil when the account does not list one.
func memberByEmail(runtime *plugin.Runtime, email string) (*mqlLaunchdarklyMember, error) {
	return lookup(runtime, strings.ToLower(strings.TrimSpace(email)), "membersByEmail", (*mqlLaunchdarkly).GetMembers,
		func(m *mqlLaunchdarklyMember) []string { return []string{strings.ToLower(m.Email.Data)} })
}

// initLaunchdarklyMember resolves a member by ID or by email address
// through the account's member listing.
func initLaunchdarklyMember(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if id := stringArg(args, "id"); id != "" {
		m, err := memberByID(runtime, id)
		if err != nil {
			return nil, nil, err
		}
		if m == nil {
			return nil, nil, notFound("launchdarkly.member", "id", id)
		}
		return nil, m, nil
	}
	if email := stringArg(args, "email"); email != "" {
		m, err := memberByEmail(runtime, email)
		if err != nil {
			return nil, nil, err
		}
		if m == nil {
			return nil, nil, notFound("launchdarkly.member", "email", email)
		}
		return nil, m, nil
	}
	return nil, nil, errors.New("launchdarkly.member requires an id or an email")
}

// --- teams ---

type mqlLaunchdarklyTeamInternal struct {
	// cacheRoleKeys holds the keys of the team's custom roles that the team
	// listing answered; rolesComplete is true when that is all of them.
	cacheRoleKeys []string
	rolesComplete bool
	// cacheMaintainerIds holds the member IDs of the team's maintainers that
	// the team listing answered; maintainersComplete is true when that is all
	// of them.
	cacheMaintainerIds  []string
	maintainersComplete bool
}

func newTeam(runtime *plugin.Runtime, t *ldapi.Team) (*mqlLaunchdarklyTeam, error) {
	key := t.GetKey()
	if key == "" {
		return nil, fmt.Errorf("LaunchDarkly returned a team without a key")
	}
	res, err := CreateResource(runtime, "launchdarkly.team", map[string]*llx.RawData{
		"__id":           llx.StringData("launchdarkly.team/" + key),
		"key":            llx.StringData(key),
		"name":           llx.StringDataPtr(t.Name),
		"description":    llx.StringDataPtr(t.Description),
		"idpSynced":      llx.BoolDataPtr(t.IdpSynced),
		"roleAttributes": llx.MapData(roleAttributes(t.RoleAttributes), types.Array(types.String)),
		"createdAt":      llx.TimeDataPtr(msTimePtr(t.CreationDate)),
		"updatedAt":      llx.TimeDataPtr(msTimePtr(t.LastModified)),
	})
	if err != nil {
		return nil, err
	}
	team := res.(*mqlLaunchdarklyTeam)
	team.cacheRoleKeys, team.rolesComplete = teamRoleKeys(t.Roles)
	team.cacheMaintainerIds, team.maintainersComplete = teamMaintainerIds(t.Maintainers)
	return team, nil
}

// teamRoleKeys returns the custom role keys of a team listing's expanded
// roles, and whether they are all of the team's roles. A team answered
// without expanded roles, or with fewer items than its total, is incomplete.
func teamRoleKeys(roles *ldapi.TeamCustomRoles) ([]string, bool) {
	if roles == nil {
		return nil, false
	}
	keys := make([]string, 0, len(roles.Items))
	for _, role := range roles.Items {
		if k := role.GetKey(); k != "" {
			keys = append(keys, k)
		}
	}
	return keys, roles.TotalCount != nil && int(*roles.TotalCount) <= len(roles.Items)
}

// teamMaintainerIds is teamRoleKeys for a team's expanded maintainers.
func teamMaintainerIds(maintainers *ldapi.TeamMaintainers) ([]string, bool) {
	if maintainers == nil {
		return nil, false
	}
	ids := make([]string, 0, len(maintainers.Items))
	for _, m := range maintainers.Items {
		if m.Id != "" {
			ids = append(ids, m.Id)
		}
	}
	return ids, maintainers.TotalCount != nil && int(*maintainers.TotalCount) <= len(maintainers.Items)
}

// members returns the account members who belong to the team, read from the
// teams of each member in the account's member listing.
func (r *mqlLaunchdarklyTeam) members() ([]any, error) {
	acc, err := account(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := acc.GetMembers()
	if all.Error != nil {
		return nil, all.Error
	}
	res := []any{}
	for _, m := range all.Data {
		member := m.(*mqlLaunchdarklyMember)
		if slices.Contains(member.cacheTeamKeys, r.Key.Data) {
			res = append(res, member)
		}
	}
	return res, nil
}

// maintainers returns the team's maintainers. The team listing answers them
// with each team; only a team with more maintainers than it answered is
// listed again.
func (r *mqlLaunchdarklyTeam) maintainers() ([]any, error) {
	ids := r.cacheMaintainerIds
	if !r.maintainersComplete {
		maintainers, err := conn(r.MqlRuntime).ListTeamMaintainers(context.Background(), r.Key.Data)
		if err != nil {
			return nil, err
		}
		ids = make([]string, 0, len(maintainers))
		for _, m := range maintainers {
			ids = append(ids, m.Id)
		}
	}
	res := []any{}
	for _, id := range ids {
		member, err := memberByID(r.MqlRuntime, id)
		if err != nil {
			return nil, err
		}
		if member != nil {
			res = append(res, member)
		}
	}
	return res, nil
}

// customRoles returns the team's custom roles. The team listing answers them
// with each team; only a team with more roles than it answered is listed
// again.
func (r *mqlLaunchdarklyTeam) customRoles() ([]any, error) {
	keys := r.cacheRoleKeys
	if !r.rolesComplete {
		roles, err := conn(r.MqlRuntime).ListTeamRoles(context.Background(), r.Key.Data)
		if err != nil {
			return nil, err
		}
		keys = make([]string, 0, len(roles))
		for _, role := range roles {
			if k := role.GetKey(); k != "" {
				keys = append(keys, k)
			}
		}
	}
	return customRolesByRef(r.MqlRuntime, keys)
}

// teamByKey returns the team with the given key, or nil when the account
// does not list one.
func teamByKey(runtime *plugin.Runtime, key string) (*mqlLaunchdarklyTeam, error) {
	return lookup(runtime, key, "teamsByKey", (*mqlLaunchdarkly).GetTeams,
		func(t *mqlLaunchdarklyTeam) []string { return []string{t.Key.Data} })
}

// initLaunchdarklyTeam resolves a team by key through the account's team
// listing.
func initLaunchdarklyTeam(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	key := stringArg(args, "key")
	if key == "" {
		return nil, nil, errors.New("launchdarkly.team requires a key")
	}
	t, err := teamByKey(runtime, key)
	if err != nil {
		return nil, nil, err
	}
	if t == nil {
		return nil, nil, notFound("launchdarkly.team", "key", key)
	}
	return nil, t, nil
}

// --- custom roles ---

func newCustomRole(runtime *plugin.Runtime, role *ldapi.CustomRole) (*mqlLaunchdarklyCustomRole, error) {
	res, err := CreateResource(runtime, "launchdarkly.customRole", map[string]*llx.RawData{
		"__id":             llx.StringData("launchdarkly.customRole/" + role.Id),
		"id":               llx.StringData(role.Id),
		"key":              llx.StringData(role.Key),
		"name":             llx.StringData(role.Name),
		"description":      llx.StringDataPtr(role.Description),
		"basePermissions":  llx.StringDataPtr(role.BasePermissions),
		"resourceCategory": llx.StringDataPtr(role.ResourceCategory),
		"policyStatements": llx.ArrayData(statements(role.Policy), types.Dict),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlLaunchdarklyCustomRole), nil
}

// customRoleRefs are the references that name a custom role: LaunchDarkly
// gives role IDs in some answers and role keys in others.
func customRoleRefs(role *mqlLaunchdarklyCustomRole) []string {
	return []string{role.Id.Data, role.Key.Data}
}

// customRoleByRef returns the custom role with the given ID or key, or nil
// when the account does not list one.
func customRoleByRef(runtime *plugin.Runtime, ref string) (*mqlLaunchdarklyCustomRole, error) {
	return lookup(runtime, ref, "customRolesByRef", (*mqlLaunchdarkly).GetCustomRoles, customRoleRefs)
}

// customRolesByRef returns the custom roles named by refs, in the order of
// refs and each role once. A reference the account does not list is left
// out.
func customRolesByRef(runtime *plugin.Runtime, refs []string) ([]any, error) {
	res := []any{}
	seen := map[*mqlLaunchdarklyCustomRole]struct{}{}
	for _, ref := range refs {
		role, err := customRoleByRef(runtime, ref)
		if err != nil {
			return nil, err
		}
		if role == nil {
			continue
		}
		if _, dup := seen[role]; dup {
			continue
		}
		seen[role] = struct{}{}
		res = append(res, role)
	}
	return res, nil
}

// namesRole reports whether refs name the role by its ID or its key.
func namesRole(refs []string, role *mqlLaunchdarklyCustomRole) bool {
	for _, ref := range refs {
		if ref != "" && (ref == role.Id.Data || ref == role.Key.Data) {
			return true
		}
	}
	return false
}

// initLaunchdarklyCustomRole resolves a custom role by ID or by key through
// the account's custom role listing.
func initLaunchdarklyCustomRole(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	field, ref := "id", stringArg(args, "id")
	if ref == "" {
		field, ref = "key", stringArg(args, "key")
	}
	if ref == "" {
		return nil, nil, errors.New("launchdarkly.customRole requires an id or a key")
	}
	role, err := customRoleByRef(runtime, ref)
	if err != nil {
		return nil, nil, err
	}
	if role == nil {
		return nil, nil, notFound("launchdarkly.customRole", field, ref)
	}
	return nil, role, nil
}

// members returns the account members the role is assigned to directly.
func (r *mqlLaunchdarklyCustomRole) members() ([]any, error) {
	acc, err := account(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := acc.GetMembers()
	if all.Error != nil {
		return nil, all.Error
	}
	res := []any{}
	for _, m := range all.Data {
		if member := m.(*mqlLaunchdarklyMember); namesRole(member.cacheCustomRoles, r) {
			res = append(res, member)
		}
	}
	return res, nil
}

// teams returns the teams the role is assigned to. Each team's roles are
// listed once and shared with team.customRoles.
func (r *mqlLaunchdarklyCustomRole) teams() ([]any, error) {
	acc, err := account(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := acc.GetTeams()
	if all.Error != nil {
		return nil, all.Error
	}
	res := []any{}
	for _, t := range all.Data {
		team := t.(*mqlLaunchdarklyTeam)
		roles := team.GetCustomRoles()
		if roles.Error != nil {
			return nil, roles.Error
		}
		for _, role := range roles.Data {
			if role.(*mqlLaunchdarklyCustomRole).Id.Data == r.Id.Data {
				res = append(res, team)
				break
			}
		}
	}
	return res, nil
}

// accessTokens returns the access tokens that act with the role.
func (r *mqlLaunchdarklyCustomRole) accessTokens() ([]any, error) {
	acc, err := account(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	all := acc.GetAccessTokens()
	if all.Error != nil {
		return nil, all.Error
	}
	res := []any{}
	for _, t := range all.Data {
		if token := t.(*mqlLaunchdarklyAccessToken); namesRole(token.cacheCustomRoleIds, r) {
			res = append(res, token)
		}
	}
	return res, nil
}

// --- access tokens ---

type mqlLaunchdarklyAccessTokenInternal struct {
	cacheMemberId      string
	cacheCustomRoleIds []string
}

// newAccessToken creates an access token resource from its metadata. The
// token value, which the listing answers with its last four characters, is
// never read.
func newAccessToken(runtime *plugin.Runtime, t *ldapi.Token) (*mqlLaunchdarklyAccessToken, error) {
	var apiVersion *int64
	if t.DefaultApiVersion != nil {
		v := int64(*t.DefaultApiVersion)
		apiVersion = &v
	}
	res, err := CreateResource(runtime, "launchdarkly.accessToken", map[string]*llx.RawData{
		"__id":              llx.StringData("launchdarkly.accessToken/" + t.Id),
		"id":                llx.StringData(t.Id),
		"name":              llx.StringDataPtr(t.Name),
		"description":       llx.StringDataPtr(t.Description),
		"role":              llx.StringDataPtr(t.Role),
		"inlineRoles":       llx.ArrayData(statements(t.InlineRole), types.Dict),
		"serviceToken":      llx.BoolDataPtr(t.ServiceToken),
		"defaultApiVersion": llx.IntDataPtr(apiVersion),
		"createdAt":         llx.TimeDataPtr(msTime(t.CreationDate)),
		"updatedAt":         llx.TimeDataPtr(msTime(t.LastModified)),
		"lastUsedAt":        llx.TimeDataPtr(msTimePtr(t.LastUsed)),
		"expiresAt":         llx.TimeDataPtr(msTimePtr(t.Expiry)),
	})
	if err != nil {
		return nil, err
	}
	token := res.(*mqlLaunchdarklyAccessToken)
	token.cacheMemberId = t.MemberId
	token.cacheCustomRoleIds = t.CustomRoleIds
	return token, nil
}

func (r *mqlLaunchdarklyAccessToken) customRoles() ([]any, error) {
	return customRolesByRef(r.MqlRuntime, r.cacheCustomRoleIds)
}

func (r *mqlLaunchdarklyAccessToken) owner() (*mqlLaunchdarklyMember, error) {
	m, err := memberByID(r.MqlRuntime, r.cacheMemberId)
	if err != nil {
		return nil, err
	}
	if m == nil {
		r.Owner.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return m, nil
}

// accessTokenByID returns the access token with the given ID, or nil when the
// scanning token cannot see one.
func accessTokenByID(runtime *plugin.Runtime, id string) (*mqlLaunchdarklyAccessToken, error) {
	return lookup(runtime, id, "accessTokensByID", (*mqlLaunchdarkly).GetAccessTokens,
		func(t *mqlLaunchdarklyAccessToken) []string { return []string{t.Id.Data} })
}

// initLaunchdarklyAccessToken resolves an access token by ID through the
// account's access token listing.
func initLaunchdarklyAccessToken(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id := stringArg(args, "id")
	if id == "" {
		return nil, nil, errors.New("launchdarkly.accessToken requires an id")
	}
	t, err := accessTokenByID(runtime, id)
	if err != nil {
		return nil, nil, err
	}
	if t == nil {
		return nil, nil, notFound("launchdarkly.accessToken", "id", id)
	}
	return nil, t, nil
}
