// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/pagerduty/connection"
)

// teamRecord is a team as GET /teams returns it.
type teamRecord struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Description *string `json:"description"`
	HTMLURL     string  `json:"html_url"`
	DefaultRole *string `json:"default_role"`
	Parent      *ref    `json:"parent"`
}

// memberRecord is one entry of GET /teams/{id}/members.
type memberRecord struct {
	User ref    `json:"user"`
	Role string `json:"role"`
}

type mqlPagerdutyTeamInternal struct {
	parentID string
}

type mqlPagerdutyTeamMemberInternal struct {
	userID string
}

func (r *mqlPagerduty) teams() ([]any, error) {
	recs, err := connection.ListAll[teamRecord](context.Background(), client(r.MqlRuntime), "/teams", "teams", nil)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		created, err := CreateResource(r.MqlRuntime, "pagerduty.team", map[string]*llx.RawData{
			"__id":        llx.StringData(rec.ID),
			"id":          llx.StringData(rec.ID),
			"name":        llx.StringData(rec.Name),
			"description": llx.StringDataPtr(rec.Description),
			"htmlUrl":     llx.StringData(rec.HTMLURL),
			"defaultRole": llx.StringDataPtr(rec.DefaultRole),
		})
		if err != nil {
			return nil, err
		}
		t := created.(*mqlPagerdutyTeam)
		t.parentID = refID(rec.Parent)
		res = append(res, t)
	}
	return res, nil
}

func (t *mqlPagerdutyTeam) parent() (*mqlPagerdutyTeam, error) {
	p, ok, err := singleRef[*mqlPagerdutyTeam](t.MqlRuntime, t.parentID, teamsByID)
	if err != nil {
		return nil, err
	}
	if !ok {
		t.Parent.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p, nil
}

func (t *mqlPagerdutyTeam) members() ([]any, error) {
	teamID := t.Id.Data
	recs, err := connection.ListAll[memberRecord](context.Background(), client(t.MqlRuntime),
		"/teams/"+url.PathEscape(teamID)+"/members", "members", nil)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		created, err := CreateResource(t.MqlRuntime, "pagerduty.team.member", map[string]*llx.RawData{
			"__id": llx.StringData(teamID + "/" + rec.User.ID),
			"role": llx.StringData(rec.Role),
		})
		if err != nil {
			return nil, err
		}
		m := created.(*mqlPagerdutyTeamMember)
		m.userID = rec.User.ID
		res = append(res, m)
	}
	return res, nil
}

func (m *mqlPagerdutyTeamMember) user() (*mqlPagerdutyUser, error) {
	u, ok, err := singleRef[*mqlPagerdutyUser](m.MqlRuntime, m.userID, usersByID)
	if err != nil {
		return nil, err
	}
	if !ok {
		m.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return u, nil
}

func (t *mqlPagerdutyTeam) services() ([]any, error) {
	return reverse(t.MqlRuntime, t.Id.Data, (*mqlPagerduty).servicesByTeam)
}

func (t *mqlPagerdutyTeam) escalationPolicies() ([]any, error) {
	return reverse(t.MqlRuntime, t.Id.Data, (*mqlPagerduty).policiesByTeam)
}

func (t *mqlPagerdutyTeam) schedules() ([]any, error) {
	return reverse(t.MqlRuntime, t.Id.Data, (*mqlPagerduty).schedulesByTeam)
}
