// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/sentry/connection"
)

func (r *mqlSentryOrganization) members() ([]any, error) {
	conn := sentryConnection(r.MqlRuntime)
	members, err := conn.Client().Members(context.Background(), conn.Organization())
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(members))
	for _, m := range members {
		res, err := CreateResource(r.MqlRuntime, ResourceSentryMember, memberArgs(m))
		if err != nil {
			return nil, err
		}
		member := res.(*mqlSentryMember)
		if m.User != nil {
			member.userID = string(m.User.ID)
		}
		out = append(out, member)
	}
	return out, nil
}

// memberArgs maps a member record to the resource's fields. A pending invite
// has no user account, so the account fields are null.
func memberArgs(m connection.Member) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"id":               llx.StringData(string(m.ID)),
		"email":            llx.StringData(m.Email),
		"name":             optString(m.Name),
		"role":             optString(m.Role()),
		"pending":          llx.BoolDataPtr(m.Pending),
		"expired":          llx.BoolDataPtr(m.Expired),
		"inviteStatus":     optString(m.InviteStatus),
		"ssoLinked":        llx.BoolDataPtr(m.Flag("sso:linked")),
		"ssoInvalid":       llx.BoolDataPtr(m.Flag("sso:invalid")),
		"idpProvisioned":   llx.BoolDataPtr(m.Flag("idp:provisioned")),
		"createdAt":        llx.TimeDataPtr(m.DateCreated),
		"twoFactorEnabled": llx.NilData,
		"active":           llx.NilData,
		"hasPasswordAuth":  llx.NilData,
		"lastLoginAt":      llx.NilData,
	}
	if m.User != nil {
		args["twoFactorEnabled"] = llx.BoolDataPtr(m.User.Has2fa)
		args["active"] = llx.BoolDataPtr(m.User.IsActive)
		args["hasPasswordAuth"] = llx.BoolDataPtr(m.User.HasPasswordAuth)
		args["lastLoginAt"] = llx.TimeDataPtr(m.User.LastLogin)
	}
	return args
}

type mqlSentryMemberInternal struct {
	// userID is the id of the member's user account, empty for a pending
	// invite. Alerts name their user owners by it.
	userID string
}

func (r *mqlSentryMember) id() (string, error) {
	return "sentry.member/" + r.Id.Data, nil
}

func initSentryMember(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return lookupInit(args, "sentry.member",
		by("id", func() (map[string]*mqlSentryMember, error) { return membersByID(runtime) }),
		by("email", func() (map[string]*mqlSentryMember, error) { return membersByEmail(runtime) }),
	)
}

func (r *mqlSentryOrganization) teams() ([]any, error) {
	conn := sentryConnection(r.MqlRuntime)
	teams, err := conn.Client().Teams(context.Background(), conn.Organization())
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(teams))
	for _, t := range teams {
		res, err := CreateResource(r.MqlRuntime, ResourceSentryTeam, map[string]*llx.RawData{
			"id":             llx.StringData(string(t.ID)),
			"slug":           llx.StringData(t.Slug),
			"name":           optString(t.Name),
			"createdAt":      llx.TimeDataPtr(t.DateCreated),
			"memberCount":    llx.IntDataPtr(t.MemberCount),
			"idpProvisioned": llx.BoolDataPtr(teamFlag(t, "idp:provisioned")),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func teamFlag(t connection.Team, name string) *bool {
	v, ok := t.Flags[name]
	if !ok {
		return nil
	}
	return &v
}

func (r *mqlSentryTeam) id() (string, error) {
	return "sentry.team/" + r.Id.Data, nil
}

func initSentryTeam(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return lookupInit(args, "sentry.team",
		by("id", func() (map[string]*mqlSentryTeam, error) { return teamsByID(runtime) }),
		by("slug", func() (map[string]*mqlSentryTeam, error) { return teamsBySlug(runtime) }),
	)
}

type mqlSentryTeamMembershipInternal struct {
	memberID string
	teamID   string
}

func (r *mqlSentryTeam) memberships() ([]any, error) {
	conn := sentryConnection(r.MqlRuntime)
	members, err := conn.Client().TeamMembers(context.Background(), conn.Organization(), r.Slug.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(members))
	for _, m := range members {
		role := ""
		if m.TeamRole != nil {
			role = *m.TeamRole
		}
		res, err := CreateResource(r.MqlRuntime, ResourceSentryTeamMembership, map[string]*llx.RawData{
			"__id": llx.StringData("sentry.team.membership/" + r.Id.Data + "/" + string(m.ID)),
			"role": optString(role),
		})
		if err != nil {
			return nil, err
		}
		tm := res.(*mqlSentryTeamMembership)
		tm.memberID = string(m.ID)
		tm.teamID = r.Id.Data
		out = append(out, tm)
	}
	return out, nil
}

// members resolves the team's memberships to organization members through
// the cached member list.
func (r *mqlSentryTeam) members() ([]any, error) {
	memberships := r.GetMemberships()
	if memberships.Error != nil {
		return nil, memberships.Error
	}
	members, err := membersByID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(memberships.Data))
	for _, item := range memberships.Data {
		tm, ok := item.(*mqlSentryTeamMembership)
		if !ok {
			continue
		}
		if m, ok := members[tm.memberID]; ok {
			out = append(out, m)
		}
	}
	return out, nil
}

func (r *mqlSentryTeamMembership) member() (*mqlSentryMember, error) {
	members, err := membersByID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if m, ok := members[r.memberID]; ok {
		return m, nil
	}
	r.Member.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlSentryTeamMembership) team() (*mqlSentryTeam, error) {
	teams, err := teamsByID(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if t, ok := teams[r.teamID]; ok {
		return t, nil
	}
	r.Team.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// teams lists the teams the member belongs to. The member list does not name
// them, so the index is built once from every team's memberships, which the
// teams cache.
func (r *mqlSentryMember) teams() ([]any, error) {
	org, err := organization(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(org, "teams/member", func() (map[string][]any, error) {
		teams := org.GetTeams()
		if teams.Error != nil {
			return nil, teams.Error
		}
		out := map[string][]any{}
		for _, item := range teams.Data {
			t, ok := item.(*mqlSentryTeam)
			if !ok {
				continue
			}
			memberships := t.GetMemberships()
			if memberships.Error != nil {
				return nil, memberships.Error
			}
			for _, m := range memberships.Data {
				if tm, ok := m.(*mqlSentryTeamMembership); ok {
					out[tm.memberID] = append(out[tm.memberID], t)
				}
			}
		}
		return out, nil
	})
	if err != nil {
		return nil, err
	}
	return nonNil(idx[r.Id.Data]), nil
}

// projects lists the organization's projects that name this team, through
// an index of the cached project list built once.
func (r *mqlSentryTeam) projects() ([]any, error) {
	org, err := organization(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(org, "projects/teamSlug", func() (map[string][]any, error) {
		list := org.GetProjects()
		if list.Error != nil {
			return nil, list.Error
		}
		return groupBy(list.Data, func(p *mqlSentryProject) []string { return p.teamSlugs }), nil
	})
	if err != nil {
		return nil, err
	}
	return nonNil(idx[r.Slug.Data]), nil
}
