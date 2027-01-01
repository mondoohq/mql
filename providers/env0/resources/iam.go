// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/url"

	"github.com/rs/zerolog/log"
	"golang.org/x/sync/errgroup"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/env0/connection"
	"go.mondoo.com/mql/types"
)

// --- users ----------------------------------------------------------------

// userRecord is the identity record env0 embeds wherever it names a user.
type userRecord struct {
	UserID     string `json:"user_id"`
	Email      string `json:"email"`
	Name       string `json:"name"`
	GivenName  string `json:"given_name"`
	FamilyName string `json:"family_name"`
	CreatedAt  string `json:"created_at"`
	LastLogin  string `json:"last_login"`
	Blocked    bool   `json:"blocked"`
}

type orgUserRecord struct {
	User   userRecord `json:"user"`
	Role   string     `json:"role"`
	Status string     `json:"status"`
}

func fetchUsers(runtime *plugin.Runtime) ([]orgUserRecord, error) {
	return cachedList(runtime, "users", loadUsers)
}

func loadUsers(runtime *plugin.Runtime) ([]orgUserRecord, error) {
	id, err := orgID(runtime)
	if err != nil {
		return nil, connection.Classify(err)
	}
	var recs []orgUserRecord
	if err := get(runtime, "/organizations/"+url.PathEscape(id)+"/users", nil, &recs); err != nil {
		return nil, err
	}
	return recs, nil
}

func newEnv0User(runtime *plugin.Runtime, rec *orgUserRecord) (*mqlEnv0User, error) {
	u := rec.User
	res, err := CreateResource(runtime, "env0.user", map[string]*llx.RawData{
		"__id":        llx.StringData(u.UserID),
		"id":          llx.StringData(u.UserID),
		"email":       llx.StringData(u.Email),
		"name":        llx.StringData(u.Name),
		"givenName":   llx.StringData(u.GivenName),
		"familyName":  llx.StringData(u.FamilyName),
		"role":        llx.StringData(rec.Role),
		"status":      llx.StringData(rec.Status),
		"blocked":     llx.BoolData(u.Blocked),
		"createdAt":   llx.TimeDataPtr(parseTime(u.CreatedAt)),
		"lastLoginAt": llx.TimeDataPtr(parseTime(u.LastLogin)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlEnv0User), nil
}

// userByID resolves a user of the organization from the cached user list. It
// returns nil when the ID names no member, for example an API key or a user
// who has left the organization.
func userByID(runtime *plugin.Runtime, id string) (*mqlEnv0User, error) {
	if id == "" {
		return nil, nil
	}
	idx, err := indexByID(runtime, "users", fetchUsers, func(r *orgUserRecord) string { return r.User.UserID })
	if err != nil {
		return nil, err
	}
	if rec, ok := idx[id]; ok {
		return newEnv0User(runtime, rec)
	}
	return nil, nil
}

func (r *mqlEnv0Organization) users() ([]any, error) {
	recs, err := fetchUsers(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		u, err := newEnv0User(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, u)
	}
	return res, nil
}

func (r *mqlEnv0User) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlEnv0User) customRole() (*mqlEnv0CustomRole, error) {
	role, err := customRoleByID(r.MqlRuntime, r.Role.Data)
	if err != nil {
		return nil, err
	}
	if role == nil {
		r.CustomRole.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return role, nil
}

// --- roles ----------------------------------------------------------------

type roleRecord struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Permissions   []string `json:"permissions"`
	IsDefaultRole bool     `json:"isDefaultRole"`
}

func fetchRoles(runtime *plugin.Runtime) ([]roleRecord, error) {
	return cachedList(runtime, "roles", loadRoles)
}

func loadRoles(runtime *plugin.Runtime) ([]roleRecord, error) {
	q, err := orgQuery(runtime)
	if err != nil {
		return nil, err
	}
	var recs []roleRecord
	if err := get(runtime, "/roles", q, &recs); err != nil {
		return nil, err
	}
	return recs, nil
}

func newEnv0CustomRole(runtime *plugin.Runtime, rec *roleRecord) (*mqlEnv0CustomRole, error) {
	res, err := CreateResource(runtime, "env0.customRole", map[string]*llx.RawData{
		"__id":        llx.StringData(rec.ID),
		"id":          llx.StringData(rec.ID),
		"name":        llx.StringData(rec.Name),
		"permissions": llx.ArrayData(strSliceToAny(rec.Permissions), types.String),
		"isDefault":   llx.BoolData(rec.IsDefaultRole),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlEnv0CustomRole), nil
}

// customRoleByID resolves a role value to a custom role. A built-in role name
// and an unknown ID both resolve to nil.
func customRoleByID(runtime *plugin.Runtime, role string) (*mqlEnv0CustomRole, error) {
	if !isCustomRole(role) {
		return nil, nil
	}
	idx, err := indexByID(runtime, "roles", fetchRoles, func(r *roleRecord) string { return r.ID })
	if err != nil {
		return nil, err
	}
	if rec, ok := idx[role]; ok {
		return newEnv0CustomRole(runtime, rec)
	}
	return nil, nil
}

func (r *mqlEnv0Organization) customRoles() ([]any, error) {
	recs, err := fetchRoles(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		role, err := newEnv0CustomRole(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, role)
	}
	return res, nil
}

func (r *mqlEnv0CustomRole) id() (string, error) {
	return r.Id.Data, nil
}

// --- teams ----------------------------------------------------------------

type teamRecord struct {
	ID            string       `json:"id"`
	Name          string       `json:"name"`
	Description   string       `json:"description"`
	IsDefaultTeam bool         `json:"isDefaultTeam"`
	Users         []userRecord `json:"users"`
}

func fetchTeams(runtime *plugin.Runtime) ([]teamRecord, error) {
	return cachedList(runtime, "teams", loadTeams)
}

func loadTeams(runtime *plugin.Runtime) ([]teamRecord, error) {
	id, err := orgID(runtime)
	if err != nil {
		return nil, connection.Classify(err)
	}
	recs, err := connection.GetKeyPaged[teamRecord](contextBG(), env0Conn(runtime), "/teams/organizations/"+url.PathEscape(id), nil, "teams")
	if err != nil {
		return nil, connection.Classify(err)
	}
	return recs, nil
}

type mqlEnv0TeamInternal struct {
	cacheUserIDs []string
}

func newEnv0Team(runtime *plugin.Runtime, rec *teamRecord) (*mqlEnv0Team, error) {
	res, err := CreateResource(runtime, "env0.team", map[string]*llx.RawData{
		"__id":        llx.StringData(rec.ID),
		"id":          llx.StringData(rec.ID),
		"name":        llx.StringData(rec.Name),
		"description": llx.StringData(rec.Description),
		"isDefault":   llx.BoolData(rec.IsDefaultTeam),
	})
	if err != nil {
		return nil, err
	}
	team := res.(*mqlEnv0Team)
	ids := make([]string, 0, len(rec.Users))
	for _, u := range rec.Users {
		ids = append(ids, u.UserID)
	}
	team.cacheUserIDs = ids
	return team, nil
}

func teamByID(runtime *plugin.Runtime, id string) (*mqlEnv0Team, error) {
	if id == "" {
		return nil, nil
	}
	idx, err := indexByID(runtime, "teams", fetchTeams, func(r *teamRecord) string { return r.ID })
	if err != nil {
		return nil, err
	}
	if rec, ok := idx[id]; ok {
		return newEnv0Team(runtime, rec)
	}
	return nil, nil
}

func (r *mqlEnv0Organization) teams() ([]any, error) {
	recs, err := fetchTeams(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		t, err := newEnv0Team(r.MqlRuntime, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, t)
	}
	return res, nil
}

func (r *mqlEnv0Team) id() (string, error) {
	return r.Id.Data, nil
}

// teams lists the teams the user is a member of, from the cached team list.
func (r *mqlEnv0User) teams() ([]any, error) {
	byUser, err := groupBy(r.MqlRuntime, "teamsByUser", fetchTeams, func(t *teamRecord) []string {
		ids := make([]string, 0, len(t.Users))
		for _, u := range t.Users {
			ids = append(ids, u.UserID)
		}
		return ids
	})
	if err != nil {
		return nil, err
	}
	recs := byUser[r.Id.Data]
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		t, err := newEnv0Team(r.MqlRuntime, rec)
		if err != nil {
			return nil, err
		}
		res = append(res, t)
	}
	return res, nil
}

// roleAssignments lists the user's access to every project. The project user
// lists are read once per connection and grouped by user, so asking every
// user costs one request per project, not one per user and project.
func (r *mqlEnv0User) roleAssignments() ([]any, error) {
	byUser, err := projectAccessByUser(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	entries := byUser[r.Id.Data]
	res := make([]any, 0, len(entries))
	for i := range entries {
		a, err := newProjectUserRoleAssignment(r.MqlRuntime, entries[i].projectID, &entries[i].rec)
		if err != nil {
			return nil, err
		}
		res = append(res, a)
	}
	return res, nil
}

// projectAccess is one entry of a project's user list, with the project it
// belongs to.
type projectAccess struct {
	projectID string
	rec       projectUserRecord
}

// projectAccessConcurrency bounds the parallel project user list reads.
const projectAccessConcurrency = 4

// projectAccessIndex is the project access of every user. refusal is set when
// no project's user list could be read. It is kept in the index, so that it is
// memoized with it: asking each user must not repeat the refused requests.
type projectAccessIndex struct {
	byUser  map[string][]projectAccess
	refusal error
}

// projectAccessByUser reads the user list of every project and groups the
// entries by user, in project list order. When no project's list could be
// read, it returns the reason instead of a user without access.
func projectAccessByUser(runtime *plugin.Runtime) (map[string][]projectAccess, error) {
	v, err := env0Conn(runtime).Memo("projectAccessByUser", func() (any, error) {
		projects, err := fetchProjects(runtime)
		if err != nil {
			return nil, err
		}
		perProject := make([][]projectUserRecord, len(projects))
		skipped := make([]error, len(projects))
		g := errgroup.Group{}
		g.SetLimit(projectAccessConcurrency)
		for i := range projects {
			g.Go(func() error {
				recs, err := fetchProjectUsers(runtime, projects[i].ID)
				if err != nil && (errors.Is(err, llx.ErrForbidden) || connection.IsNotFound(err)) {
					// One project the key cannot read leaves the others'
					// access intact.
					log.Debug().Err(err).Str("project", projects[i].ID).Msg("env0> skipping project user list")
					skipped[i] = err
					return nil
				}
				perProject[i] = recs
				return err
			})
		}
		if err := g.Wait(); err != nil {
			return nil, err
		}
		if refusal := allSkipped(skipped); refusal != nil {
			return projectAccessIndex{refusal: refusal}, nil
		}
		byUser := map[string][]projectAccess{}
		for i, recs := range perProject {
			for _, rec := range recs {
				byUser[rec.UserID] = append(byUser[rec.UserID], projectAccess{projectID: projects[i].ID, rec: rec})
			}
		}
		return projectAccessIndex{byUser: byUser}, nil
	})
	if err != nil {
		return nil, err
	}
	index := v.(projectAccessIndex)
	return index.byUser, index.refusal
}

// allSkipped returns why no partition could be read, or nil when at least one
// answered or there are none. A refusal is preferred over a 404, since it says
// what to fix.
func allSkipped(skipped []error) error {
	var reason error
	for _, err := range skipped {
		if err == nil {
			return nil
		}
		if reason == nil || (!errors.Is(reason, llx.ErrForbidden) && errors.Is(err, llx.ErrForbidden)) {
			reason = err
		}
	}
	return reason
}

func (r *mqlEnv0Team) members() ([]any, error) {
	res := []any{}
	for _, id := range r.cacheUserIDs {
		u, err := userByID(r.MqlRuntime, id)
		if err != nil {
			return nil, err
		}
		if u != nil {
			res = append(res, u)
		}
	}
	return res, nil
}

func (r *mqlEnv0Team) roleAssignments() ([]any, error) {
	org, err := orgID(r.MqlRuntime)
	if err != nil {
		return nil, connection.Classify(err)
	}
	all, err := teamRoleAssignments(r.MqlRuntime, scopeOrganization, org)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, a := range all {
		if a.(*mqlEnv0TeamRoleAssignment).cacheTeamID == r.Id.Data {
			res = append(res, a)
		}
	}
	return res, nil
}

// --- role assignments -----------------------------------------------------

const (
	scopeOrganization = "ORGANIZATION"
	scopeProject      = "PROJECT"
	scopeEnvironment  = "ENVIRONMENT"
)

type teamRoleAssignmentRecord struct {
	ID            string `json:"id"`
	TeamID        string `json:"teamId"`
	Role          string `json:"role"`
	ProjectID     string `json:"projectId"`
	EnvironmentID string `json:"environmentId"`
	Inherited     bool   `json:"inherited"`
}

type mqlEnv0TeamRoleAssignmentInternal struct {
	cacheTeamID        string
	cacheProjectID     string
	cacheEnvironmentID string
}

// scopeQueryKey maps an assignment scope to the query parameter that selects
// it.
func scopeQueryKey(scope string) string {
	switch scope {
	case scopeProject:
		return "projectId"
	case scopeEnvironment:
		return "environmentId"
	default:
		return "organizationId"
	}
}

// teamRoleAssignments lists the team role assignments on one target. The
// target, not the record, names the project or environment: an inherited
// assignment carries its parent project's ID.
func teamRoleAssignments(runtime *plugin.Runtime, scope, targetID string) ([]any, error) {
	load := func(runtime *plugin.Runtime) ([]teamRoleAssignmentRecord, error) {
		var recs []teamRoleAssignmentRecord
		q := url.Values{scopeQueryKey(scope): []string{targetID}}
		err := get(runtime, "/roles/assignments/teams", q, &recs)
		return recs, err
	}
	var recs []teamRoleAssignmentRecord
	var err error
	if scope == scopeOrganization {
		// Every team filters the organization assignments, so they are read
		// once per connection.
		recs, err = cachedList(runtime, "teamRoleAssignments/"+targetID, load)
	} else {
		recs, err = load(runtime)
	}
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		a, err := CreateResource(runtime, "env0.teamRoleAssignment", map[string]*llx.RawData{
			"__id":      llx.StringData("teamRoleAssignment/" + scope + "/" + targetID + "/" + rec.TeamID + "/" + rec.ID),
			"scope":     llx.StringData(scope),
			"role":      llx.StringData(rec.Role),
			"inherited": llx.BoolData(rec.Inherited),
		})
		if err != nil {
			return nil, err
		}
		ta := a.(*mqlEnv0TeamRoleAssignment)
		ta.cacheTeamID = rec.TeamID
		switch scope {
		case scopeProject:
			ta.cacheProjectID = targetID
		case scopeEnvironment:
			ta.cacheEnvironmentID = targetID
		}
		res = append(res, ta)
	}
	return res, nil
}

func (r *mqlEnv0Organization) teamRoleAssignments() ([]any, error) {
	return teamRoleAssignments(r.MqlRuntime, scopeOrganization, r.Id.Data)
}

func (r *mqlEnv0TeamRoleAssignment) team() (*mqlEnv0Team, error) {
	t, err := teamByID(r.MqlRuntime, r.cacheTeamID)
	if err != nil {
		return nil, err
	}
	if t == nil {
		r.Team.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (r *mqlEnv0TeamRoleAssignment) customRole() (*mqlEnv0CustomRole, error) {
	role, err := customRoleByID(r.MqlRuntime, r.Role.Data)
	if err != nil {
		return nil, err
	}
	if role == nil {
		r.CustomRole.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return role, nil
}

func (r *mqlEnv0TeamRoleAssignment) project() (*mqlEnv0Project, error) {
	p, err := projectByID(r.MqlRuntime, r.cacheProjectID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func (r *mqlEnv0TeamRoleAssignment) environment() (*mqlEnv0Environment, error) {
	e, err := environmentByID(r.MqlRuntime, r.cacheEnvironmentID)
	if err != nil {
		return nil, err
	}
	if e == nil {
		r.Environment.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return e, nil
}

type mqlEnv0UserRoleAssignmentInternal struct {
	cacheUserID        string
	cacheProjectID     string
	cacheEnvironmentID string
	cacheTeamID        string
}

// projectUserRecord is one entry of the users with access to a project.
type projectUserRecord struct {
	UserID       string `json:"userId"`
	Role         string `json:"role"`
	AccessSource string `json:"accessSource"`
	TeamID       string `json:"teamId"`
	Inherited    bool   `json:"inherited"`
}

// environmentUserRecord is one direct user assignment on an environment.
type environmentUserRecord struct {
	ID     string `json:"id"`
	UserID string `json:"userId"`
	Role   string `json:"role"`
}

const accessSourceEnvironment = "environment_assignment"

func newUserRoleAssignment(runtime *plugin.Runtime, id, scope, role, accessSource string, inherited bool) (*mqlEnv0UserRoleAssignment, error) {
	a, err := CreateResource(runtime, "env0.userRoleAssignment", map[string]*llx.RawData{
		"__id":         llx.StringData(id),
		"scope":        llx.StringData(scope),
		"role":         llx.StringData(role),
		"accessSource": llx.StringData(accessSource),
		"inherited":    llx.BoolData(inherited),
	})
	if err != nil {
		return nil, err
	}
	return a.(*mqlEnv0UserRoleAssignment), nil
}

func fetchProjectUsers(runtime *plugin.Runtime, projectID string) ([]projectUserRecord, error) {
	var recs []projectUserRecord
	if err := get(runtime, "/projects/"+url.PathEscape(projectID)+"/users", nil, &recs); err != nil {
		return nil, err
	}
	return recs, nil
}

func newProjectUserRoleAssignment(runtime *plugin.Runtime, projectID string, rec *projectUserRecord) (*mqlEnv0UserRoleAssignment, error) {
	id := "userRoleAssignment/PROJECT/" + projectID + "/" + rec.UserID + "/" + rec.AccessSource + "/" + rec.TeamID
	a, err := newUserRoleAssignment(runtime, id, scopeProject, rec.Role, rec.AccessSource, rec.Inherited)
	if err != nil {
		return nil, err
	}
	a.cacheUserID = rec.UserID
	a.cacheProjectID = projectID
	a.cacheTeamID = rec.TeamID
	return a, nil
}

func projectUserRoleAssignments(runtime *plugin.Runtime, projectID string) ([]any, error) {
	recs, err := fetchProjectUsers(runtime, projectID)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		a, err := newProjectUserRoleAssignment(runtime, projectID, &recs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, a)
	}
	return res, nil
}

func environmentUserRoleAssignments(runtime *plugin.Runtime, environmentID string) ([]any, error) {
	var recs []environmentUserRecord
	q := url.Values{"environmentId": []string{environmentID}}
	if err := get(runtime, "/roles/assignments/users", q, &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		id := "userRoleAssignment/ENVIRONMENT/" + environmentID + "/" + rec.UserID + "/" + rec.ID
		a, err := newUserRoleAssignment(runtime, id, scopeEnvironment, rec.Role, accessSourceEnvironment, false)
		if err != nil {
			return nil, err
		}
		a.cacheUserID = rec.UserID
		a.cacheEnvironmentID = environmentID
		res = append(res, a)
	}
	return res, nil
}

func (r *mqlEnv0UserRoleAssignment) user() (*mqlEnv0User, error) {
	u, err := userByID(r.MqlRuntime, r.cacheUserID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return u, nil
}

func (r *mqlEnv0UserRoleAssignment) customRole() (*mqlEnv0CustomRole, error) {
	role, err := customRoleByID(r.MqlRuntime, r.Role.Data)
	if err != nil {
		return nil, err
	}
	if role == nil {
		r.CustomRole.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return role, nil
}

func (r *mqlEnv0UserRoleAssignment) project() (*mqlEnv0Project, error) {
	p, err := projectByID(r.MqlRuntime, r.cacheProjectID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func (r *mqlEnv0UserRoleAssignment) environment() (*mqlEnv0Environment, error) {
	e, err := environmentByID(r.MqlRuntime, r.cacheEnvironmentID)
	if err != nil {
		return nil, err
	}
	if e == nil {
		r.Environment.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return e, nil
}

func (r *mqlEnv0UserRoleAssignment) team() (*mqlEnv0Team, error) {
	t, err := teamByID(r.MqlRuntime, r.cacheTeamID)
	if err != nil {
		return nil, err
	}
	if t == nil {
		r.Team.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}
