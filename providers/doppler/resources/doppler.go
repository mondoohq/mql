// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/doppler/connection"
	"go.mondoo.com/mql/types"
)

// --- API records ----------------------------------------------------------

type workplaceRecord struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	BillingEmail  string `json:"billing_email"`
	SecurityEmail string `json:"security_email"`
}

type workplaceUserRecord struct {
	ID        string          `json:"id"`
	Access    string          `json:"access"`
	CreatedAt connection.Time `json:"created_at"`
	User      struct {
		Email    string `json:"email"`
		Name     string `json:"name"`
		Username string `json:"username"`
	} `json:"user"`
}

// roleRecord is a workplace or a project role. Project roles carry no
// is_inline_role.
type roleRecord struct {
	Identifier   string          `json:"identifier"`
	Name         string          `json:"name"`
	Permissions  []string        `json:"permissions"`
	IsCustomRole bool            `json:"is_custom_role"`
	IsInlineRole bool            `json:"is_inline_role"`
	CreatedAt    connection.Time `json:"created_at"`
}

type roleRef struct {
	Identifier string `json:"identifier"`
}

type groupRecord struct {
	Slug               string          `json:"slug"`
	Name               string          `json:"name"`
	CreatedAt          connection.Time `json:"created_at"`
	DefaultProjectRole *roleRef        `json:"default_project_role"`
	WorkplaceRole      *roleRef        `json:"workplace_role"`
	Projects           []struct {
		Slug string   `json:"slug"`
		Name string   `json:"name"`
		Role *roleRef `json:"role"`
	} `json:"projects"`
	Members []struct {
		Type string `json:"type"`
		Slug string `json:"slug"`
	} `json:"members"`
}

type serviceAccountRecord struct {
	Slug          string          `json:"slug"`
	Name          string          `json:"name"`
	CreatedAt     connection.Time `json:"created_at"`
	WorkplaceRole *roleRecord     `json:"workplace_role"`
}

type apiTokenRecord struct {
	Slug       string          `json:"slug"`
	Name       string          `json:"name"`
	CreatedAt  connection.Time `json:"created_at"`
	LastSeenAt connection.Time `json:"last_seen_at"`
	ExpiresAt  connection.Time `json:"expires_at"`
}

// --- helpers --------------------------------------------------------------

func dopplerConn(runtime *plugin.Runtime) *connection.DopplerConnection {
	return runtime.Connection.(*connection.DopplerConnection)
}

// rootOf returns the cached root resource of the runtime.
func rootOf(runtime *plugin.Runtime) (*mqlDoppler, error) {
	res, err := CreateResource(runtime, "doppler", nil)
	if err != nil {
		return nil, err
	}
	return res.(*mqlDoppler), nil
}

func strSliceToAny(in []string) []any {
	out := make([]any, len(in))
	for i := range in {
		out[i] = in[i]
	}
	return out
}

// argString reads a string init argument, or "" when it is absent.
func argString(args map[string]*llx.RawData, key string) string {
	raw, ok := args[key]
	if !ok || raw == nil {
		return ""
	}
	s, _ := raw.Value.(string)
	return s
}

// errNotFound marks a reference that does not resolve to a modeled resource,
// for example a sync that points to a config that was deleted.
var errNotFound = errors.New("not found")

// --- root -----------------------------------------------------------------

func (r *mqlDoppler) id() (string, error) {
	return "doppler", nil
}

func (r *mqlDoppler) workplace() (*mqlDopplerWorkplace, error) {
	var resp struct {
		Workplace workplaceRecord `json:"workplace"`
	}
	if err := dopplerConn(r.MqlRuntime).Get(context.Background(), "/v3/workplace", nil, &resp); err != nil {
		return nil, err
	}
	w := resp.Workplace
	res, err := CreateResource(r.MqlRuntime, "doppler.workplace", map[string]*llx.RawData{
		"__id":          llx.StringData("doppler.workplace/" + w.ID),
		"id":            llx.StringData(w.ID),
		"name":          llx.StringData(w.Name),
		"billingEmail":  llx.StringData(w.BillingEmail),
		"securityEmail": llx.StringData(w.SecurityEmail),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDopplerWorkplace), nil
}

func (r *mqlDoppler) currentToken() (*mqlDopplerToken, error) {
	me, err := dopplerConn(r.MqlRuntime).Me(context.Background())
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "doppler.token", map[string]*llx.RawData{
		"__id":       llx.StringData("doppler.token/" + me.Slug),
		"slug":       llx.StringData(me.Slug),
		"name":       llx.StringData(me.Name),
		"type":       llx.StringData(me.Type),
		"createdAt":  llx.TimeDataPtr(me.CreatedAt.Ptr()),
		"lastUsedAt": llx.TimeDataPtr(me.LastSeenAt.Ptr()),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDopplerToken), nil
}

func (r *mqlDoppler) users() ([]any, error) {
	conn := dopplerConn(r.MqlRuntime)
	records, err := connection.GetPages[workplaceUserRecord](context.Background(), conn, "/v3/workplace/users", nil, "workplace_users", 0)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(records))
	for i := range records {
		u := records[i]
		obj, err := CreateResource(r.MqlRuntime, "doppler.workplaceUser", map[string]*llx.RawData{
			"__id":      llx.StringData("doppler.workplaceUser/" + u.ID),
			"id":        llx.StringData(u.ID),
			"email":     llx.StringData(u.User.Email),
			"name":      llx.StringData(u.User.Name),
			"username":  llx.StringData(u.User.Username),
			"access":    llx.StringData(u.Access),
			"createdAt": llx.TimeDataPtr(u.CreatedAt.Ptr()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (r *mqlDoppler) groups() ([]any, error) {
	conn := dopplerConn(r.MqlRuntime)
	records, err := connection.GetPages[groupRecord](context.Background(), conn, "/v3/workplace/groups", nil, "groups", 0)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(records))
	for i := range records {
		g := records[i]
		obj, err := CreateResource(r.MqlRuntime, "doppler.group", map[string]*llx.RawData{
			"__id":      llx.StringData("doppler.group/" + g.Slug),
			"slug":      llx.StringData(g.Slug),
			"name":      llx.StringData(g.Name),
			"createdAt": llx.TimeDataPtr(g.CreatedAt.Ptr()),
		})
		if err != nil {
			return nil, err
		}
		group := obj.(*mqlDopplerGroup)
		if g.DefaultProjectRole != nil {
			group.defaultRoleID = g.DefaultProjectRole.Identifier
		}
		if g.WorkplaceRole != nil {
			group.workplaceRoleID = g.WorkplaceRole.Identifier
		}
		res = append(res, group)
	}
	return res, nil
}

func newWorkplaceRole(runtime *plugin.Runtime, id string, rec *roleRecord) (*mqlDopplerWorkplaceRole, error) {
	obj, err := CreateResource(runtime, "doppler.workplaceRole", map[string]*llx.RawData{
		"__id":         llx.StringData(id),
		"identifier":   llx.StringData(rec.Identifier),
		"name":         llx.StringData(rec.Name),
		"permissions":  llx.ArrayData(strSliceToAny(rec.Permissions), types.String),
		"isCustomRole": llx.BoolData(rec.IsCustomRole),
		"isInlineRole": llx.BoolData(rec.IsInlineRole),
		"createdAt":    llx.TimeDataPtr(rec.CreatedAt.Ptr()),
	})
	if err != nil {
		return nil, err
	}
	return obj.(*mqlDopplerWorkplaceRole), nil
}

func (r *mqlDoppler) workplaceRoles() ([]any, error) {
	var resp struct {
		Roles []roleRecord `json:"roles"`
	}
	if err := dopplerConn(r.MqlRuntime).Get(context.Background(), "/v3/workplace/roles", nil, &resp); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(resp.Roles))
	for i := range resp.Roles {
		role, err := newWorkplaceRole(r.MqlRuntime, "doppler.workplaceRole/"+resp.Roles[i].Identifier, &resp.Roles[i])
		if err != nil {
			return nil, err
		}
		res = append(res, role)
	}
	return res, nil
}

func (r *mqlDoppler) projectRoles() ([]any, error) {
	var resp struct {
		Roles []roleRecord `json:"roles"`
	}
	if err := dopplerConn(r.MqlRuntime).Get(context.Background(), "/v3/projects/roles", nil, &resp); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(resp.Roles))
	for i := range resp.Roles {
		rec := resp.Roles[i]
		obj, err := CreateResource(r.MqlRuntime, "doppler.projectRole", map[string]*llx.RawData{
			"__id":         llx.StringData("doppler.projectRole/" + rec.Identifier),
			"identifier":   llx.StringData(rec.Identifier),
			"name":         llx.StringData(rec.Name),
			"permissions":  llx.ArrayData(strSliceToAny(rec.Permissions), types.String),
			"isCustomRole": llx.BoolData(rec.IsCustomRole),
			"createdAt":    llx.TimeDataPtr(rec.CreatedAt.Ptr()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (r *mqlDoppler) serviceAccounts() ([]any, error) {
	conn := dopplerConn(r.MqlRuntime)
	records, err := connection.GetPages[serviceAccountRecord](context.Background(), conn, "/v3/workplace/service_accounts", nil, "service_accounts", 0)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(records))
	for i := range records {
		sa := records[i]
		obj, err := CreateResource(r.MqlRuntime, "doppler.serviceAccount", map[string]*llx.RawData{
			"__id":      llx.StringData("doppler.serviceAccount/" + sa.Slug),
			"slug":      llx.StringData(sa.Slug),
			"name":      llx.StringData(sa.Name),
			"createdAt": llx.TimeDataPtr(sa.CreatedAt.Ptr()),
		})
		if err != nil {
			return nil, err
		}
		account := obj.(*mqlDopplerServiceAccount)
		account.role = sa.WorkplaceRole
		res = append(res, account)
	}
	return res, nil
}

// --- lookups over the cached root lists -----------------------------------

// keyIndex maps keys to the elements of a cached root list. It is built on
// the first lookup and kept; a failed list is not kept, so the next lookup
// asks again.
type keyIndex[T any] struct {
	mu sync.Mutex
	m  map[string]T
}

func (ix *keyIndex[T]) find(load func() *plugin.TValue[[]any], keys func(T) []string, key string) (T, error) {
	ix.mu.Lock()
	defer ix.mu.Unlock()
	var zero T
	if ix.m == nil {
		list := load()
		if list.Error != nil {
			return zero, list.Error
		}
		m := make(map[string]T, len(list.Data))
		for _, it := range list.Data {
			v := it.(T)
			for _, k := range keys(v) {
				if _, dup := m[k]; k != "" && !dup {
					m[k] = v
				}
			}
		}
		ix.m = m
	}
	if v, ok := ix.m[key]; ok {
		return v, nil
	}
	return zero, errNotFound
}

// mqlDopplerInternal holds the indexes over the root lists and the reverse
// edges computed from them.
type mqlDopplerInternal struct {
	usersByID             keyIndex[*mqlDopplerWorkplaceUser]
	usersByEmail          keyIndex[*mqlDopplerWorkplaceUser]
	groupsBySlug          keyIndex[*mqlDopplerGroup]
	serviceAccountsBySlug keyIndex[*mqlDopplerServiceAccount]
	workplaceRolesByID    keyIndex[*mqlDopplerWorkplaceRole]
	projectRolesByID      keyIndex[*mqlDopplerProjectRole]
	projectsByKey         keyIndex[*mqlDopplerProject]
	integrationsBySlug    keyIndex[*mqlDopplerIntegration]

	edgeLock sync.Mutex
	// groupsOfUser maps a workplace user id to the groups it is a member of.
	groupsOfUser map[string][]any
	// membershipsOf maps "<member type>/<member slug>" to its project
	// memberships across all projects.
	membershipsOf map[string][]any
}

func findUser(runtime *plugin.Runtime, id string) (*mqlDopplerWorkplaceUser, error) {
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	return root.usersByID.find(root.GetUsers, func(u *mqlDopplerWorkplaceUser) []string {
		return []string{u.Id.Data}
	}, id)
}

// findUserByEmail matches a workplace user by email address, ignoring case.
func findUserByEmail(runtime *plugin.Runtime, email string) (*mqlDopplerWorkplaceUser, error) {
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	return root.usersByEmail.find(root.GetUsers, func(u *mqlDopplerWorkplaceUser) []string {
		return []string{strings.ToLower(u.Email.Data)}
	}, strings.ToLower(email))
}

// findWorkplaceRole matches a workplace-wide role by identifier. Inline roles
// of service accounts are not in the workplace role list.
func findWorkplaceRole(runtime *plugin.Runtime, identifier string) (*mqlDopplerWorkplaceRole, error) {
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	return root.workplaceRolesByID.find(root.GetWorkplaceRoles, func(r *mqlDopplerWorkplaceRole) []string {
		return []string{r.Identifier.Data}
	}, identifier)
}

func findGroup(runtime *plugin.Runtime, slug string) (*mqlDopplerGroup, error) {
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	return root.groupsBySlug.find(root.GetGroups, func(g *mqlDopplerGroup) []string {
		return []string{g.Slug.Data}
	}, slug)
}

func findServiceAccount(runtime *plugin.Runtime, slug string) (*mqlDopplerServiceAccount, error) {
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	return root.serviceAccountsBySlug.find(root.GetServiceAccounts, func(sa *mqlDopplerServiceAccount) []string {
		return []string{sa.Slug.Data}
	}, slug)
}

func findProjectRole(runtime *plugin.Runtime, identifier string) (*mqlDopplerProjectRole, error) {
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	return root.projectRolesByID.find(root.GetProjectRoles, func(r *mqlDopplerProjectRole) []string {
		return []string{r.Identifier.Data}
	}, identifier)
}

// findProject matches a project by slug or by id. Activity logs and config
// records name a project by its id; everything else uses the slug.
func findProject(runtime *plugin.Runtime, key string) (*mqlDopplerProject, error) {
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	return root.projectsByKey.find(root.GetProjects, func(p *mqlDopplerProject) []string {
		return []string{p.Slug.Data, p.Id.Data}
	}, key)
}

// groupsOf returns the groups whose members include the workplace user. It
// reads the detail of every group once and keeps the result on the root.
func (r *mqlDoppler) groupsOf(userID string) ([]any, error) {
	r.edgeLock.Lock()
	defer r.edgeLock.Unlock()
	if r.groupsOfUser == nil {
		groups := r.GetGroups()
		if groups.Error != nil {
			return nil, groups.Error
		}
		m := map[string][]any{}
		for _, it := range groups.Data {
			g := it.(*mqlDopplerGroup)
			detail, err := g.fetchDetail()
			if err != nil {
				return nil, err
			}
			for _, member := range detail.Members {
				if member.Type == "workplace_user" {
					m[member.Slug] = append(m[member.Slug], g)
				}
			}
		}
		r.groupsOfUser = m
	}
	res := r.groupsOfUser[userID]
	if res == nil {
		res = []any{}
	}
	return res, nil
}

// projectMembershipsOf returns the project memberships of a member, by its
// type (workplace_user, group, service_account) and slug, across all
// projects. It reads the members of every project once and keeps the result
// on the root.
func (r *mqlDoppler) projectMembershipsOf(memberType, slug string) ([]any, error) {
	r.edgeLock.Lock()
	defer r.edgeLock.Unlock()
	if r.membershipsOf == nil {
		projects := r.GetProjects()
		if projects.Error != nil {
			return nil, projects.Error
		}
		m := map[string][]any{}
		for _, it := range projects.Data {
			members := it.(*mqlDopplerProject).GetMembers()
			if members.Error != nil {
				return nil, members.Error
			}
			for _, mit := range members.Data {
				pm := mit.(*mqlDopplerProjectMember)
				key := pm.Type.Data + "/" + pm.Slug.Data
				m[key] = append(m[key], pm)
			}
		}
		r.membershipsOf = m
	}
	res := r.membershipsOf[memberType+"/"+slug]
	if res == nil {
		res = []any{}
	}
	return res, nil
}

// --- init: lookups by key ------------------------------------------------

func initDopplerWorkplaceUser(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id := argString(args, "id")
	email := argString(args, "email")
	var u *mqlDopplerWorkplaceUser
	var err error
	switch {
	case id != "":
		u, err = findUser(runtime, id)
		if err == nil && email != "" && !strings.EqualFold(u.Email.Data, email) {
			err = errNotFound
		}
	case email != "":
		u, err = findUserByEmail(runtime, email)
	default:
		return nil, nil, errors.New("doppler.workplaceUser requires an id or an email")
	}
	if errors.Is(err, errNotFound) {
		if id != "" {
			return nil, nil, fmt.Errorf("doppler.workplaceUser with id %q not found", id)
		}
		return nil, nil, fmt.Errorf("doppler.workplaceUser with email %q not found", email)
	}
	if err != nil {
		return nil, nil, err
	}
	return nil, u, nil
}

func initDopplerGroup(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	slug := argString(args, "slug")
	if slug == "" {
		return nil, nil, errors.New("doppler.group requires a slug")
	}
	g, err := findGroup(runtime, slug)
	if errors.Is(err, errNotFound) {
		return nil, nil, fmt.Errorf("doppler.group with slug %q not found", slug)
	}
	if err != nil {
		return nil, nil, err
	}
	return nil, g, nil
}

func initDopplerWorkplaceRole(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	identifier := argString(args, "identifier")
	if identifier == "" {
		return nil, nil, errors.New("doppler.workplaceRole requires an identifier")
	}
	role, err := findWorkplaceRole(runtime, identifier)
	if errors.Is(err, errNotFound) {
		return nil, nil, fmt.Errorf("doppler.workplaceRole with identifier %q not found", identifier)
	}
	if err != nil {
		return nil, nil, err
	}
	return nil, role, nil
}

func initDopplerProjectRole(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	identifier := argString(args, "identifier")
	if identifier == "" {
		return nil, nil, errors.New("doppler.projectRole requires an identifier")
	}
	role, err := findProjectRole(runtime, identifier)
	if errors.Is(err, errNotFound) {
		return nil, nil, fmt.Errorf("doppler.projectRole with identifier %q not found", identifier)
	}
	if err != nil {
		return nil, nil, err
	}
	return nil, role, nil
}

func initDopplerServiceAccount(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	slug := argString(args, "slug")
	if slug == "" {
		return nil, nil, errors.New("doppler.serviceAccount requires a slug")
	}
	sa, err := findServiceAccount(runtime, slug)
	if errors.Is(err, errNotFound) {
		return nil, nil, fmt.Errorf("doppler.serviceAccount with slug %q not found", slug)
	}
	if err != nil {
		return nil, nil, err
	}
	return nil, sa, nil
}

// --- workplace ------------------------------------------------------------

func (r *mqlDopplerWorkplace) id() (string, error) {
	return r.__id, nil
}

func (r *mqlDopplerToken) id() (string, error) {
	return r.__id, nil
}

// --- workplace users ------------------------------------------------------

func (u *mqlDopplerWorkplaceUser) groups() ([]any, error) {
	root, err := rootOf(u.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return root.groupsOf(u.Id.Data)
}

func (u *mqlDopplerWorkplaceUser) projectMemberships() ([]any, error) {
	root, err := rootOf(u.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return root.projectMembershipsOf("workplace_user", u.Id.Data)
}

// --- groups ---------------------------------------------------------------

type mqlDopplerGroupInternal struct {
	defaultRoleID   string
	workplaceRoleID string

	lock         sync.Mutex
	detailLoaded bool
	detail       *groupRecord
}

// fetchDetail reads the group detail, which carries the members and projects
// the list response omits.
func (g *mqlDopplerGroup) fetchDetail() (*groupRecord, error) {
	g.lock.Lock()
	defer g.lock.Unlock()
	if g.detailLoaded {
		return g.detail, nil
	}
	var resp struct {
		Group groupRecord `json:"group"`
	}
	path := "/v3/workplace/groups/group/" + url.PathEscape(g.Slug.Data)
	if err := dopplerConn(g.MqlRuntime).Get(context.Background(), path, nil, &resp); err != nil {
		return nil, err
	}
	g.detail = &resp.Group
	g.detailLoaded = true
	return g.detail, nil
}

func (g *mqlDopplerGroup) workplaceRole() (*mqlDopplerWorkplaceRole, error) {
	if g.workplaceRoleID == "" {
		g.WorkplaceRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	role, err := findWorkplaceRole(g.MqlRuntime, g.workplaceRoleID)
	if errors.Is(err, errNotFound) {
		g.WorkplaceRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return role, err
}

func (g *mqlDopplerGroup) defaultProjectRole() (*mqlDopplerProjectRole, error) {
	if g.defaultRoleID == "" {
		g.DefaultProjectRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	role, err := findProjectRole(g.MqlRuntime, g.defaultRoleID)
	if errors.Is(err, errNotFound) {
		g.DefaultProjectRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return role, err
}

func (g *mqlDopplerGroup) members() ([]any, error) {
	detail, err := g.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, m := range detail.Members {
		if m.Type != "workplace_user" {
			continue
		}
		u, err := findUser(g.MqlRuntime, m.Slug)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		res = append(res, u)
	}
	return res, nil
}

func (g *mqlDopplerGroup) projects() ([]any, error) {
	detail, err := g.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, p := range detail.Projects {
		project, err := findProject(g.MqlRuntime, p.Slug)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		res = append(res, project)
	}
	return res, nil
}

// --- service accounts -----------------------------------------------------

type mqlDopplerServiceAccountInternal struct {
	role *roleRecord
}

func (s *mqlDopplerServiceAccount) workplaceRole() (*mqlDopplerWorkplaceRole, error) {
	if s.role == nil || s.role.Identifier == "" {
		s.WorkplaceRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	// An inline role belongs to this one service account, so its identifier is
	// not a workplace-wide key.
	id := "doppler.workplaceRole/" + s.role.Identifier
	if s.role.IsInlineRole {
		id = "doppler.workplaceRole/" + s.Slug.Data + "/" + s.role.Identifier
	}
	return newWorkplaceRole(s.MqlRuntime, id, s.role)
}

func (s *mqlDopplerServiceAccount) projectMemberships() ([]any, error) {
	root, err := rootOf(s.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return root.projectMembershipsOf("service_account", s.Slug.Data)
}

func (s *mqlDopplerServiceAccount) apiTokens() ([]any, error) {
	conn := dopplerConn(s.MqlRuntime)
	path := "/v3/workplace/service_accounts/service_account/" + url.PathEscape(s.Slug.Data) + "/tokens"
	records, err := connection.GetPages[apiTokenRecord](context.Background(), conn, path, nil, "api_tokens", 0)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(records))
	for i := range records {
		t := records[i]
		obj, err := CreateResource(s.MqlRuntime, "doppler.serviceAccountToken", map[string]*llx.RawData{
			"__id":       llx.StringData(fmt.Sprintf("doppler.serviceAccountToken/%s/%s", s.Slug.Data, t.Slug)),
			"slug":       llx.StringData(t.Slug),
			"name":       llx.StringData(t.Name),
			"createdAt":  llx.TimeDataPtr(t.CreatedAt.Ptr()),
			"lastUsedAt": llx.TimeDataPtr(t.LastSeenAt.Ptr()),
			"expiresAt":  llx.TimeDataPtr(t.ExpiresAt.Ptr()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}
