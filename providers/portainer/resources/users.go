// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"time"

	"github.com/portainer/client-api-go/v2/pkg/models"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/portainer/connection"
)

// userTheme reads the account's UI theme. The top-level UserTheme field is
// deprecated; the value Portainer maintains lives in ThemeSettings, so prefer
// that and fall back to the legacy field for older instances.
func userTheme(u *models.PortainereeUser) string {
	if u.ThemeSettings != nil && u.ThemeSettings.Color != "" {
		return u.ThemeSettings.Color
	}
	return u.UserTheme
}

func newMqlPortainerUser(runtime *plugin.Runtime, u *models.PortainereeUser) (*mqlPortainerUser, error) {
	res, err := CreateResource(runtime, "portainer.user", map[string]*llx.RawData{
		"__id":     llx.StringData("portainer.user/" + strconv.FormatInt(u.ID, 10)),
		"id":       llx.IntData(u.ID),
		"username": llx.StringData(u.Username),
		"role":     llx.StringData(connection.UserRole(u.Role)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlPortainerUser), nil
}

// details reads the account's full record. ok is false when the token may not
// read it and refusals are reported as null (v13 behavior).
func (r *mqlPortainerUser) details() (u *models.PortainereeUser, ok bool, err error) {
	conn := r.MqlRuntime.Connection.(*connection.PortainerConnection)
	u, err = conn.UserDetails(r.Id.Data)
	if err != nil {
		if !plugin.StructuredErrors() && connection.IsForbidden(err) {
			log.Debug().Int64("user", r.Id.Data).Msg("not permitted to read this Portainer account")
			return nil, false, nil
		}
		return nil, false, refusalError(err)
	}
	return u, u != nil, nil
}

func (r *mqlPortainerUser) useCache() (bool, error) {
	u, ok, err := r.details()
	if !ok {
		r.UseCache.State = plugin.StateIsNull | plugin.StateIsSet
		return false, err
	}
	return u.UseCache, nil
}

func (r *mqlPortainerUser) theme() (string, error) {
	u, ok, err := r.details()
	if !ok {
		r.Theme.State = plugin.StateIsNull | plugin.StateIsSet
		return "", err
	}
	return userTheme(u), nil
}

func (r *mqlPortainerUser) tokenIssueAt() (*time.Time, error) {
	u, ok, err := r.details()
	if !ok || u.TokenIssueAt == 0 {
		r.TokenIssueAt.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, err
	}
	return unixTimePtr(u.TokenIssueAt), nil
}

// authorizations is null when the instance computes none, which is not the
// same as an account holding none.
func (r *mqlPortainerUser) authorizations() ([]any, error) {
	u, ok, err := r.details()
	if err != nil {
		return nil, err
	}
	if ok {
		if names, computed := grantedAuthorizations(u.PortainerAuthorizations); computed {
			return names, nil
		}
	}
	r.Authorizations.State = plugin.StateIsNull | plugin.StateIsSet
	return nil, nil
}

func (r *mqlPortainer) users() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.PortainerConnection)

	users, err := conn.Users()
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(users))
	for _, u := range users {
		mqlUser, err := newMqlPortainerUser(r.MqlRuntime, u)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlUser)
	}
	return res, nil
}

// teams returns the teams the user is a member of, resolved through the
// instance team memberships.
func (r *mqlPortainerUser) teams() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.PortainerConnection)

	memberships, err := conn.TeamMemberships()
	if err != nil {
		return nil, err
	}
	teams, err := conn.Teams()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, t := range userTeams(memberships, teams, r.Id.Data) {
		mqlTeam, err := newMqlPortainerTeam(r.MqlRuntime, t.ID, t.Name)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlTeam)
	}
	return res, nil
}

// userTeams resolves the memberships of one user to the matching teams.
//
// A membership can reference a team that is not in the list: the teams endpoint
// only returns the caller's own teams for non-administrator tokens, and
// orphaned memberships outlive a deleted team. Those are skipped rather than
// emitting a team with an empty name, which would also poison the resource
// cache for that team id, since the first resource created under a given __id
// is the one every later lookup returns.
func userTeams(memberships []*models.PortainerTeamMembership, teams []*models.PortainerTeam, userID int64) []*models.PortainerTeam {
	teamByID := make(map[int64]*models.PortainerTeam, len(teams))
	for _, t := range teams {
		teamByID[t.ID] = t
	}

	res := []*models.PortainerTeam{}
	for _, m := range memberships {
		if m.UserID != userID {
			continue
		}
		if t, ok := teamByID[m.TeamID]; ok {
			res = append(res, t)
		}
	}
	return res
}
