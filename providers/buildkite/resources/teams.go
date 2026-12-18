// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/buildkite/connection"
)

func (o *mqlBuildkiteOrganization) members() ([]any, error) {
	recs, err := graphQLList[memberRecord](context.Background(), conn(o.MqlRuntime), membersQuery)
	if err != nil {
		return nil, connection.Classify(err, "graphql")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		args := map[string]*llx.RawData{
			"__id":              llx.StringData("buildkite.organization.member/" + rec.UUID),
			"id":                llx.StringData(rec.UUID),
			"role":              llx.StringData(rec.Role),
			"createdAt":         llx.TimeDataPtr(rec.CreatedAt),
			"lastSeenAt":        llx.TimeDataPtr(rec.LastSeenAt),
			"ssoMode":           llx.NilData,
			"twoFactorEnabled":  llx.NilData,
			"passwordProtected": llx.NilData,
			"userId":            llx.NilData,
			"name":              llx.NilData,
			"email":             llx.NilData,
		}
		if rec.SSO != nil {
			args["ssoMode"] = llx.StringDataPtr(rec.SSO.Mode)
		}
		if rec.Security != nil {
			args["twoFactorEnabled"] = llx.BoolDataPtr(rec.Security.TwoFactorEnabled)
			args["passwordProtected"] = llx.BoolDataPtr(rec.Security.PasswordProtected)
		}
		if rec.User != nil {
			args["userId"] = llx.StringData(rec.User.UUID)
			args["name"] = llx.StringData(rec.User.Name)
			args["email"] = llx.StringData(rec.User.Email)
		}
		r, err := CreateResource(o.MqlRuntime, "buildkite.organization.member", args)
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// teams lists the teams a member belongs to from the organization's
// user-to-teams index.
func (m *mqlBuildkiteOrganizationMember) teams() ([]any, error) {
	org, err := organization(m.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := org.teamsByUser()
	if err != nil {
		return nil, err
	}
	return listOrEmpty(idx[m.UserId.Data]), nil
}

// teamsByUser maps each user UUID to the teams they belong to. It reads every
// team's member list once (one paged request per team) and is built once per
// organization, so asking every member for their teams costs no more than
// asking one.
func (o *mqlBuildkiteOrganization) teamsByUser() (map[string][]any, error) {
	o.teamsByUserLock.Lock()
	defer o.teamsByUserLock.Unlock()
	if o.teamsByUserID != nil {
		return o.teamsByUserID, nil
	}
	teams := o.GetTeams()
	if teams.Error != nil {
		return nil, teams.Error
	}
	idx := map[string][]any{}
	for _, t := range resourceList[*mqlBuildkiteTeam](teams.Data) {
		tm := t.GetMembers()
		if tm.Error != nil {
			return nil, tm.Error
		}
		seen := map[string]bool{}
		for _, x := range resourceList[*mqlBuildkiteTeamMember](tm.Data) {
			if x.userID == "" || seen[x.userID] {
				continue
			}
			seen[x.userID] = true
			idx[x.userID] = append(idx[x.userID], t)
		}
	}
	o.teamsByUserID = idx
	return idx, nil
}

// apiAccessTokens lists the organization's API access tokens the member owns.
func (m *mqlBuildkiteOrganizationMember) apiAccessTokens() ([]any, error) {
	org, err := organization(m.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := org.tokensByOwner()
	if err != nil {
		return nil, err
	}
	return listOrEmpty(idx[m.UserId.Data]), nil
}

// tokensByOwner maps each user UUID to the API access tokens they own, built
// once from the organization's token list.
func (o *mqlBuildkiteOrganization) tokensByOwner() (map[string][]any, error) {
	o.tokensByOwnerLock.Lock()
	defer o.tokensByOwnerLock.Unlock()
	if o.tokensByOwnerUserID != nil {
		return o.tokensByOwnerUserID, nil
	}
	tokens := o.GetApiAccessTokens()
	if tokens.Error != nil {
		return nil, tokens.Error
	}
	idx := map[string][]any{}
	for _, t := range resourceList[*mqlBuildkiteApiAccessToken](tokens.Data) {
		if t.cacheOwnerID != "" {
			idx[t.cacheOwnerID] = append(idx[t.cacheOwnerID], t)
		}
	}
	o.tokensByOwnerUserID = idx
	return idx, nil
}

func (o *mqlBuildkiteOrganization) teams() ([]any, error) {
	c := conn(o.MqlRuntime)
	recs, err := connection.GetPaged[teamRecord](context.Background(), c, c.OrgPath("teams"))
	if err != nil {
		return nil, connection.Classify(err, "read_teams")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		r, err := CreateResource(o.MqlRuntime, "buildkite.team", map[string]*llx.RawData{
			"__id":                        llx.StringData("buildkite.team/" + rec.ID),
			"id":                          llx.StringData(rec.ID),
			"graphqlId":                   llx.StringData(rec.GraphQLID),
			"name":                        llx.StringData(rec.Name),
			"slug":                        llx.StringData(rec.Slug),
			"description":                 llx.StringDataPtr(rec.Description),
			"privacy":                     llx.StringData(rec.Privacy),
			"isDefault":                   llx.BoolDataPtr(rec.Default),
			"defaultMemberRole":           llx.StringDataPtr(rec.DefaultMemberRole),
			"membersCanCreatePipelines":   llx.BoolDataPtr(rec.MembersCanCreatePipelines),
			"membersCanCreateSuites":      llx.BoolDataPtr(rec.MembersCanCreateSuites),
			"membersCanCreateRegistries":  llx.BoolDataPtr(rec.MembersCanCreateRegistries),
			"membersCanDestroyRegistries": llx.BoolDataPtr(rec.MembersCanDestroyRegistries),
			"membersCanDestroyPackages":   llx.BoolDataPtr(rec.MembersCanDestroyPackages),
			"createdAt":                   llx.TimeDataPtr(rec.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

type mqlBuildkiteTeamMemberInternal struct {
	cacheTeam *mqlBuildkiteTeam
	userID    string
}

func (t *mqlBuildkiteTeam) members() ([]any, error) {
	c := conn(t.MqlRuntime)
	recs, err := connection.GetPaged[teamMemberRecord](context.Background(), c, c.OrgPath("teams", t.Id.Data, "members"))
	if err != nil {
		return nil, connection.Classify(err, "read_teams")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		r, err := CreateResource(t.MqlRuntime, "buildkite.team.member", map[string]*llx.RawData{
			"__id":      llx.StringData("buildkite.team.member/" + t.Id.Data + "/" + rec.UserID),
			"userName":  llx.StringData(rec.UserName),
			"role":      llx.StringData(rec.Role),
			"createdAt": llx.TimeDataPtr(rec.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		tm := r.(*mqlBuildkiteTeamMember)
		tm.cacheTeam = t
		tm.userID = rec.UserID
		res = append(res, tm)
	}
	return res, nil
}

func (tm *mqlBuildkiteTeamMember) team() (*mqlBuildkiteTeam, error) {
	return tm.cacheTeam, nil
}

func (tm *mqlBuildkiteTeamMember) member() (*mqlBuildkiteOrganizationMember, error) {
	org, err := organization(tm.MqlRuntime)
	if err != nil {
		return nil, err
	}
	m, err := org.memberByUserID(tm.userID)
	if err != nil {
		return nil, err
	}
	if m == nil {
		tm.Member.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return m, nil
}

type mqlBuildkitePipelineTeamInternal struct {
	cacheTeam  *mqlBuildkiteTeam
	pipelineID string
}

func (t *mqlBuildkiteTeam) pipelines() ([]any, error) {
	c := conn(t.MqlRuntime)
	recs, err := connection.GetPaged[teamPipelineRecord](context.Background(), c, c.OrgPath("teams", t.Id.Data, "pipelines"))
	if err != nil {
		return nil, connection.Classify(err, "read_teams")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		r, err := CreateResource(t.MqlRuntime, "buildkite.pipelineTeam", map[string]*llx.RawData{
			"__id":        llx.StringData("buildkite.pipelineTeam/" + t.Id.Data + "/" + rec.PipelineID),
			"accessLevel": llx.StringData(rec.AccessLevel),
			"createdAt":   llx.TimeDataPtr(rec.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		pt := r.(*mqlBuildkitePipelineTeam)
		pt.cacheTeam = t
		pt.pipelineID = rec.PipelineID
		res = append(res, pt)
	}
	return res, nil
}

func (pt *mqlBuildkitePipelineTeam) team() (*mqlBuildkiteTeam, error) {
	return pt.cacheTeam, nil
}

func (pt *mqlBuildkitePipelineTeam) pipeline() (*mqlBuildkitePipeline, error) {
	org, err := organization(pt.MqlRuntime)
	if err != nil {
		return nil, err
	}
	p, err := org.pipelineByID(pt.pipelineID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		pt.Pipeline.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}
