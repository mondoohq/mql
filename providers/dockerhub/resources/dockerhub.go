// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/dockerhub/connection"
	"go.mondoo.com/mql/types"
)

func conn(runtime *plugin.Runtime) *connection.DockerhubConnection {
	return runtime.Connection.(*connection.DockerhubConnection)
}

func timeData(t connection.Time) *llx.RawData {
	return llx.TimeDataPtr(t.T)
}

func strSlice(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

// --- dockerhub ---

func (r *mqlDockerhub) id() (string, error) {
	return "dockerhub", nil
}

// repositories lists the scanned namespace. When the scan covers an
// organization, that is the organization's list, so the two fields share one
// walk of the repository endpoint.
func (r *mqlDockerhub) repositories() ([]any, error) {
	org, err := orgResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if org != nil {
		repos := org.GetRepositories()
		return repos.Data, repos.Error
	}
	return listRepositories(r.MqlRuntime, conn(r.MqlRuntime).Namespace())
}

func (r *mqlDockerhub) personalAccessTokens() ([]any, error) {
	c := conn(r.MqlRuntime)
	tokens, err := c.ListAccessTokens(context.Background())
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(tokens))
	for _, t := range tokens {
		o, err := CreateResource(r.MqlRuntime, "dockerhub.personalAccessToken", map[string]*llx.RawData{
			"__id":             llx.StringData("dockerhub.personalAccessToken/" + t.UUID),
			"uuid":             llx.StringData(t.UUID),
			"label":            llx.StringData(t.TokenLabel),
			"scopes":           llx.ArrayData(strSlice(t.Scopes), types.String),
			"active":           llx.BoolData(t.IsActive),
			"generatedBy":      llx.StringData(t.GeneratedBy),
			"clientId":         llx.StringData(t.ClientID),
			"creatorIp":        llx.StringData(t.CreatorIP),
			"creatorUserAgent": llx.StringData(t.CreatorUA),
			"createdAt":        timeData(t.CreatedAt),
			"lastUsedAt":       timeData(t.LastUsed),
			"expiresAt":        timeData(t.ExpiresAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}

// --- dockerhub.organization ---

type mqlDockerhubOrganizationInternal struct {
	profileOnce sync.Once
	profile     *connection.Org
	profileErr  error

	settingsOnce sync.Once
	settings     *connection.OrgSettings
	settingsErr  error

	ramOnce sync.Once
	ram     *connection.RegistryAccessManagement
	ramErr  error

	nsOnce sync.Once
	ns     *connection.NamespaceSettings
	nsErr  error

	regOnce sync.Once
	reg     *connection.RegistrySettings
	regErr  error

	// Username and team name lookups, built once from the member and team
	// lists. Keys are lower-cased: Docker IDs and team names compare
	// case-insensitively.
	indexMu       sync.Mutex
	membersByName map[string]*mqlDockerhubOrganizationMember
	teamsByName   map[string]*mqlDockerhubOrganizationTeam
}

func initDockerhubOrganization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	name := ""
	if x, ok := args["name"]; ok {
		if s, ok := x.Value.(string); ok {
			name = s
		}
	}
	if name == "" {
		name = conn(runtime).Organization()
	}
	if name == "" {
		return nil, nil, errors.New("dockerhub.organization requires an organization; connect with --organization")
	}
	args["name"] = llx.StringData(name)
	args["__id"] = llx.StringData(orgID(name))
	return args, nil, nil
}

func orgID(name string) string {
	return "dockerhub.organization/" + strings.ToLower(name)
}

func (r *mqlDockerhubOrganization) id() (string, error) {
	return orgID(r.Name.Data), nil
}

func (r *mqlDockerhubOrganization) loadProfile() (*connection.Org, error) {
	r.profileOnce.Do(func() {
		r.profile, r.profileErr = conn(r.MqlRuntime).GetOrg(context.Background(), r.Name.Data)
		r.profileErr = connection.Classify(r.profileErr)
	})
	return r.profile, r.profileErr
}

func (r *mqlDockerhubOrganization) fullName() (string, error) {
	p, err := r.loadProfile()
	if err != nil {
		return "", err
	}
	return p.FullName, nil
}

func (r *mqlDockerhubOrganization) company() (string, error) {
	p, err := r.loadProfile()
	if err != nil {
		return "", err
	}
	return p.Company, nil
}

func (r *mqlDockerhubOrganization) location() (string, error) {
	p, err := r.loadProfile()
	if err != nil {
		return "", err
	}
	return p.Location, nil
}

func (r *mqlDockerhubOrganization) createdAt() (*time.Time, error) {
	p, err := r.loadProfile()
	if err != nil {
		return nil, err
	}
	if p.DateJoined.T == nil {
		r.CreatedAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p.DateJoined.T, nil
}

func (r *mqlDockerhubOrganization) members() ([]any, error) {
	members, err := conn(r.MqlRuntime).ListOrgMembers(context.Background(), r.Name.Data)
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(members))
	for _, m := range members {
		o, err := CreateResource(r.MqlRuntime, "dockerhub.organization.member", map[string]*llx.RawData{
			"__id":        llx.StringData(memberID(r.Name.Data, m.Username)),
			"id":          llx.StringData(m.ID),
			"username":    llx.StringData(m.Username),
			"fullName":    llx.StringData(m.FullName),
			"email":       llx.StringData(m.Email),
			"type":        llx.StringData(m.Type),
			"role":        llx.StringData(m.Role),
			"isGuest":     llx.BoolData(m.IsGuest),
			"createdAt":   timeData(m.DateJoined),
			"lastLoginAt": timeData(m.LastLoggedInAt),
			"lastSeenAt":  timeData(m.LastSeenAt),
		})
		if err != nil {
			return nil, err
		}
		mem := o.(*mqlDockerhubOrganizationMember)
		mem.org = r
		mem.teamNames = m.Groups
		res = append(res, o)
	}
	return res, nil
}

func memberID(org, username string) string {
	return orgID(org) + "/member/" + strings.ToLower(username)
}

// memberByUsername finds a member in the organization's member list. It
// returns nil when the user is not a member.
func (r *mqlDockerhubOrganization) memberByUsername(username string) (*mqlDockerhubOrganizationMember, error) {
	if username == "" {
		return nil, nil
	}
	r.indexMu.Lock()
	defer r.indexMu.Unlock()
	if r.membersByName == nil {
		members := r.GetMembers()
		if members.Error != nil {
			return nil, members.Error
		}
		idx := make(map[string]*mqlDockerhubOrganizationMember, len(members.Data))
		for _, m := range members.Data {
			mem := m.(*mqlDockerhubOrganizationMember)
			idx[strings.ToLower(mem.Username.Data)] = mem
		}
		r.membersByName = idx
	}
	return r.membersByName[strings.ToLower(username)], nil
}

func (r *mqlDockerhubOrganization) invites() ([]any, error) {
	invites, err := conn(r.MqlRuntime).ListOrgInvites(context.Background(), r.Name.Data)
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(invites))
	for _, i := range invites {
		o, err := CreateResource(r.MqlRuntime, "dockerhub.organization.invite", map[string]*llx.RawData{
			"__id":            llx.StringData(orgID(r.Name.Data) + "/invite/" + i.ID),
			"id":              llx.StringData(i.ID),
			"invitee":         llx.StringData(i.Invitee),
			"inviterUsername": llx.StringData(i.InviterUsername),
			"role":            llx.StringData(i.Role),
			"createdAt":       timeData(i.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		inv := o.(*mqlDockerhubOrganizationInvite)
		inv.org = r
		inv.teamName = i.Team
		res = append(res, o)
	}
	return res, nil
}

func (r *mqlDockerhubOrganization) teams() ([]any, error) {
	teams, err := conn(r.MqlRuntime).ListOrgTeams(context.Background(), r.Name.Data)
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(teams))
	for _, t := range teams {
		role := ""
		if t.Role != nil {
			role = *t.Role
		}
		o, err := CreateResource(r.MqlRuntime, "dockerhub.organization.team", map[string]*llx.RawData{
			"__id":        llx.StringData(orgID(r.Name.Data) + "/team/" + strconv.FormatInt(t.ID, 10)),
			"id":          llx.IntData(t.ID),
			"uuid":        llx.StringData(t.UUID),
			"name":        llx.StringData(t.Name),
			"description": llx.StringData(t.Description),
			"memberCount": llx.IntData(t.MemberCount),
			"role":        llx.StringData(role),
		})
		if err != nil {
			return nil, err
		}
		o.(*mqlDockerhubOrganizationTeam).org = r
		res = append(res, o)
	}
	return res, nil
}

// teamByName finds a team in the organization's team list. Team names are
// unique within an organization. It returns nil when no team has the name.
func (r *mqlDockerhubOrganization) teamByName(name string) (*mqlDockerhubOrganizationTeam, error) {
	if name == "" {
		return nil, nil
	}
	r.indexMu.Lock()
	defer r.indexMu.Unlock()
	if r.teamsByName == nil {
		teams := r.GetTeams()
		if teams.Error != nil {
			return nil, teams.Error
		}
		idx := make(map[string]*mqlDockerhubOrganizationTeam, len(teams.Data))
		for _, t := range teams.Data {
			team := t.(*mqlDockerhubOrganizationTeam)
			idx[strings.ToLower(team.Name.Data)] = team
		}
		r.teamsByName = idx
	}
	return r.teamsByName[strings.ToLower(name)], nil
}

func (r *mqlDockerhubOrganization) repositories() ([]any, error) {
	return listRepositories(r.MqlRuntime, r.Name.Data)
}

func (r *mqlDockerhubOrganization) accessTokens() ([]any, error) {
	tokens, err := conn(r.MqlRuntime).ListOrgAccessTokens(context.Background(), r.Name.Data)
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(tokens))
	for _, t := range tokens {
		o, err := CreateResource(r.MqlRuntime, "dockerhub.organization.accessToken", map[string]*llx.RawData{
			"__id":              llx.StringData(orgID(r.Name.Data) + "/accessToken/" + t.ID),
			"id":                llx.StringData(t.ID),
			"label":             llx.StringData(t.Label),
			"createdByUsername": llx.StringData(t.CreatedBy),
			"active":            llx.BoolData(t.IsActive),
			"createdAt":         timeData(t.CreatedAt),
			"lastUsedAt":        timeData(t.LastUsedAt),
			"expiresAt":         timeData(t.ExpiresAt),
		})
		if err != nil {
			return nil, err
		}
		o.(*mqlDockerhubOrganizationAccessToken).org = r
		o.(*mqlDockerhubOrganizationAccessToken).listDescription = t.Description
		res = append(res, o)
	}
	return res, nil
}

func (r *mqlDockerhubOrganization) loadSettings() (*connection.OrgSettings, error) {
	r.settingsOnce.Do(func() {
		r.settings, r.settingsErr = conn(r.MqlRuntime).GetOrgSettings(context.Background(), r.Name.Data)
		r.settingsErr = connection.Classify(r.settingsErr)
	})
	return r.settings, r.settingsErr
}

func (r *mqlDockerhubOrganization) imageAccessManagementEnabled() (bool, error) {
	s, err := r.loadSettings()
	if err != nil {
		return false, err
	}
	return s.RestrictedImages.Enabled, nil
}

func (r *mqlDockerhubOrganization) imageAccessManagementOfficialImagesAllowed() (bool, error) {
	s, err := r.loadSettings()
	if err != nil {
		return false, err
	}
	return s.RestrictedImages.AllowOfficialImages, nil
}

func (r *mqlDockerhubOrganization) imageAccessManagementVerifiedPublishersAllowed() (bool, error) {
	s, err := r.loadSettings()
	if err != nil {
		return false, err
	}
	return s.RestrictedImages.AllowVerifiedPublishers, nil
}

func (r *mqlDockerhubOrganization) loadRAM() (*connection.RegistryAccessManagement, error) {
	r.ramOnce.Do(func() {
		r.ram, r.ramErr = conn(r.MqlRuntime).GetRegistryAccessManagement(context.Background(), r.Name.Data)
		r.ramErr = connection.Classify(r.ramErr)
	})
	return r.ram, r.ramErr
}

func (r *mqlDockerhubOrganization) registryAccessManagementEnabled() (bool, error) {
	s, err := r.loadRAM()
	if err != nil {
		return false, err
	}
	return s.Enabled, nil
}

func (r *mqlDockerhubOrganization) registryAccessManagementDockerHubAllowed() (bool, error) {
	s, err := r.loadRAM()
	if err != nil {
		return false, err
	}
	return s.DockerHubAllowed(), nil
}

func (r *mqlDockerhubOrganization) registryAccessManagementCustomRegistries() ([]any, error) {
	s, err := r.loadRAM()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(s.CustomRegistries))
	for _, cr := range s.CustomRegistries {
		res = append(res, map[string]any{
			"address":      cr.Address,
			"friendlyName": cr.FriendlyName,
			"allowed":      cr.Allowed,
		})
	}
	return res, nil
}

func (r *mqlDockerhubOrganization) loadNamespaceSettings() (*connection.NamespaceSettings, error) {
	r.nsOnce.Do(func() {
		r.ns, r.nsErr = conn(r.MqlRuntime).GetNamespaceSettings(context.Background(), r.Name.Data)
		r.nsErr = connection.Classify(r.nsErr)
	})
	return r.ns, r.nsErr
}

func (r *mqlDockerhubOrganization) publicRepositoriesDisabled() (bool, error) {
	s, err := r.loadNamespaceSettings()
	if err != nil {
		return false, err
	}
	return s.DisablePublicRepositories, nil
}

func (r *mqlDockerhubOrganization) memberNamespacePushDisabled() (bool, error) {
	s, err := r.loadNamespaceSettings()
	if err != nil {
		return false, err
	}
	return s.DisablePushMemberNamespaces, nil
}

func (r *mqlDockerhubOrganization) repositoryAllowlistEnabled() (bool, error) {
	s, err := r.loadNamespaceSettings()
	if err != nil {
		return false, err
	}
	return s.RepositoryAllowlistEnabled, nil
}

func (r *mqlDockerhubOrganization) defaultRepositoryVisibility() (string, error) {
	r.regOnce.Do(func() {
		r.reg, r.regErr = conn(r.MqlRuntime).GetRegistrySettings(context.Background(), r.Name.Data)
		r.regErr = connection.Classify(r.regErr)
	})
	if r.regErr != nil {
		return "", r.regErr
	}
	return r.reg.DefaultRepoVisibility, nil
}

func (r *mqlDockerhubOrganization) auditLog() ([]any, error) {
	to := time.Now()
	logs, err := conn(r.MqlRuntime).ListAuditLogs(context.Background(), r.Name.Data, to.Add(-connection.AuditLogWindow), to)
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(logs))
	seen := map[string]int{}
	for _, l := range logs {
		ts := ""
		if l.Timestamp.T != nil {
			ts = l.Timestamp.T.UTC().Format(time.RFC3339Nano)
		}
		data := l.Data
		if data == nil {
			data = map[string]any{}
		}
		// Events carry no id. The key is a hash of the event, so it does not
		// change when newer events shift the list. Identical events are told
		// apart by how often the same key was seen before.
		key := auditLogKey(l)
		n := seen[key]
		seen[key]++
		if n > 0 {
			key += "/" + strconv.Itoa(n)
		}
		o, err := CreateResource(r.MqlRuntime, "dockerhub.organization.auditLogEntry", map[string]*llx.RawData{
			"__id":              llx.StringData(orgID(r.Name.Data) + "/auditLog/" + ts + "/" + key),
			"action":            llx.StringData(l.Action),
			"name":              llx.StringData(l.Name),
			"actorName":         llx.StringData(l.Actor),
			"actionDescription": llx.StringData(l.ActionDescription),
			"data":              llx.DictData(data),
			"createdAt":         timeData(l.Timestamp),
		})
		if err != nil {
			return nil, err
		}
		o.(*mqlDockerhubOrganizationAuditLogEntry).org = r
		res = append(res, o)
	}
	return res, nil
}

// auditLogKey hashes the fields that identify an audit log event. encoding/json
// sorts map keys, so the same data always hashes the same.
func auditLogKey(l connection.AuditLog) string {
	h := sha256.New()
	ts := ""
	if l.Timestamp.T != nil {
		ts = l.Timestamp.T.UTC().Format(time.RFC3339Nano)
	}
	data, _ := json.Marshal(l.Data)
	for _, part := range []string{ts, l.Action, l.Name, l.Actor, l.ActionDescription, string(data)} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// orgResource returns the organization the scan covers, or nil when it covers
// a personal account.
func orgResource(runtime *plugin.Runtime) (*mqlDockerhubOrganization, error) {
	if conn(runtime).Organization() == "" {
		return nil, nil
	}
	res, err := NewResource(runtime, "dockerhub.organization", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDockerhubOrganization), nil
}

// --- dockerhub.organization.member ---

type mqlDockerhubOrganizationMemberInternal struct {
	org       *mqlDockerhubOrganization
	teamNames []string
}

func (r *mqlDockerhubOrganizationMember) teams() ([]any, error) {
	if r.org == nil {
		return []any{}, nil
	}
	res := []any{}
	for _, name := range r.teamNames {
		t, err := r.org.teamByName(name)
		if err != nil {
			return nil, err
		}
		if t != nil {
			res = append(res, t)
		}
	}
	return res, nil
}

// --- dockerhub.organization.invite ---

type mqlDockerhubOrganizationInviteInternal struct {
	org      *mqlDockerhubOrganization
	teamName string
}

func (r *mqlDockerhubOrganizationInvite) inviter() (*mqlDockerhubOrganizationMember, error) {
	var m *mqlDockerhubOrganizationMember
	var err error
	if r.org != nil {
		m, err = r.org.memberByUsername(r.InviterUsername.Data)
		if err != nil {
			return nil, err
		}
	}
	if m == nil {
		r.Inviter.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return m, nil
}

func (r *mqlDockerhubOrganizationInvite) team() (*mqlDockerhubOrganizationTeam, error) {
	var t *mqlDockerhubOrganizationTeam
	var err error
	if r.org != nil {
		t, err = r.org.teamByName(r.teamName)
		if err != nil {
			return nil, err
		}
	}
	if t == nil {
		r.Team.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return t, nil
}

// --- dockerhub.organization.team ---

type mqlDockerhubOrganizationTeamInternal struct {
	org *mqlDockerhubOrganization
}

func (r *mqlDockerhubOrganizationTeam) members() ([]any, error) {
	if r.org == nil {
		return []any{}, nil
	}
	tm, err := conn(r.MqlRuntime).ListTeamMembers(context.Background(), r.org.Name.Data, r.Name.Data)
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(tm))
	for _, m := range tm {
		mem, err := r.org.memberByUsername(m.Username)
		if err != nil {
			return nil, err
		}
		if mem != nil {
			res = append(res, mem)
		}
	}
	return res, nil
}

// --- dockerhub.organization.accessToken ---

type mqlDockerhubOrganizationAccessTokenInternal struct {
	org             *mqlDockerhubOrganization
	listDescription *string

	detailOnce sync.Once
	detail     *connection.OrgAccessToken
	detailErr  error
}

// loadDetail reads the token on its own; the list answer carries no
// resources.
func (r *mqlDockerhubOrganizationAccessToken) loadDetail() (*connection.OrgAccessToken, error) {
	r.detailOnce.Do(func() {
		r.detail, r.detailErr = conn(r.MqlRuntime).GetOrgAccessToken(context.Background(), r.org.Name.Data, r.Id.Data)
		r.detailErr = connection.Classify(r.detailErr)
	})
	return r.detail, r.detailErr
}

func (r *mqlDockerhubOrganizationAccessToken) description() (string, error) {
	d := r.listDescription
	if d == nil && r.org != nil {
		t, err := r.loadDetail()
		if err != nil {
			return "", err
		}
		d = t.Description
	}
	if d == nil || *d == "" {
		r.Description.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d, nil
}

func (r *mqlDockerhubOrganizationAccessToken) createdBy() (*mqlDockerhubOrganizationMember, error) {
	var m *mqlDockerhubOrganizationMember
	var err error
	if r.org != nil {
		m, err = r.org.memberByUsername(r.CreatedByUsername.Data)
		if err != nil {
			return nil, err
		}
	}
	if m == nil {
		r.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return m, nil
}

func (r *mqlDockerhubOrganizationAccessToken) resources() ([]any, error) {
	if r.org == nil {
		return []any{}, nil
	}
	t, err := r.loadDetail()
	if err != nil {
		return nil, err
	}
	return orgTokenResources(t.Resources), nil
}

func orgTokenResources(in []connection.OrgAccessTokenResource) []any {
	res := make([]any, 0, len(in))
	for _, x := range in {
		res = append(res, map[string]any{
			"type":   x.Type,
			"path":   x.Path,
			"scopes": strSlice(x.Scopes),
		})
	}
	return res
}

// --- dockerhub.organization.auditLogEntry ---

type mqlDockerhubOrganizationAuditLogEntryInternal struct {
	org *mqlDockerhubOrganization
}

func (r *mqlDockerhubOrganizationAuditLogEntry) actor() (*mqlDockerhubOrganizationMember, error) {
	var m *mqlDockerhubOrganizationMember
	var err error
	if r.org != nil {
		m, err = r.org.memberByUsername(r.ActorName.Data)
		if err != nil {
			return nil, err
		}
	}
	if m == nil {
		r.Actor.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return m, nil
}
