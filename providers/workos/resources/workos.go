// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/workos/connection"
	"go.mondoo.com/mql/types"
)

func client(runtime *plugin.Runtime) *connection.Client {
	return runtime.Connection.(*connection.WorkosConnection).Client()
}

// parseTime reads an API timestamp. An absent value is nil, never the zero
// time; a value that is not a timestamp is a MalformedData error.
func parseTime(s *string) (*time.Time, error) {
	if s == nil || *s == "" {
		return nil, nil
	}
	t, err := time.Parse(time.RFC3339Nano, *s)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("workos: timestamp %q: %w", *s, err))
	}
	return &t, nil
}

// timeData is the field value of an API timestamp: null when absent, and an
// error on the field, not a silent null, when the API sent something that is
// not a timestamp.
func timeData(s *string) *llx.RawData {
	t, err := parseTime(s)
	if err != nil {
		return &llx.RawData{Type: types.Time, Error: err}
	}
	return llx.TimeDataPtr(t)
}

func strOrEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func stringMap(m map[string]string) map[string]any {
	res := make(map[string]any, len(m))
	for k, v := range m {
		res[k] = v
	}
	return res
}

func stringList(l []string) []any {
	res := make([]any, len(l))
	for i := range l {
		res[i] = l[i]
	}
	return res
}

func stringListData(l []string) *llx.RawData {
	return llx.ArrayData(stringList(l), types.String)
}

// rootResource returns the cached workos root resource.
func rootResource(runtime *plugin.Runtime) (*mqlWorkos, error) {
	res, err := CreateResource(runtime, "workos", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlWorkos), nil
}

type mqlWorkosInternal struct {
	indexLock sync.Mutex
	// Indexes over the cached root lists, each built once on first use.
	orgsByID          map[string]*mqlWorkosOrganization
	usersByID         map[string]*mqlWorkosUser
	ssoConnectionsIdx *orgScopedIndex
	directoriesIdx    *orgScopedIndex
	envRolesBySlug    map[string]*mqlWorkosRole
}

// orgScopedIndex indexes a root list by ID and by organization ID. byOrg keeps
// the list order.
type orgScopedIndex struct {
	byID  map[string]any
	byOrg map[string][]any
}

func newOrgScopedIndex(list []any, ids func(any) (id string, organizationID string)) *orgScopedIndex {
	idx := &orgScopedIndex{
		byID:  make(map[string]any, len(list)),
		byOrg: map[string][]any{},
	}
	for _, x := range list {
		id, orgID := ids(x)
		idx.byID[id] = x
		if orgID != "" {
			idx.byOrg[orgID] = append(idx.byOrg[orgID], x)
		}
	}
	return idx
}

// ofOrganization returns the entries of one organization, never nil.
func (idx *orgScopedIndex) ofOrganization(organizationID string) []any {
	res := idx.byOrg[organizationID]
	if res == nil {
		return []any{}
	}
	return res
}

func (r *mqlWorkos) organizationIndex() (map[string]*mqlWorkosOrganization, error) {
	r.indexLock.Lock()
	defer r.indexLock.Unlock()
	if r.orgsByID != nil {
		return r.orgsByID, nil
	}
	orgs := r.GetOrganizations()
	if orgs.Error != nil {
		return nil, orgs.Error
	}
	idx := make(map[string]*mqlWorkosOrganization, len(orgs.Data))
	for _, x := range orgs.Data {
		o := x.(*mqlWorkosOrganization)
		idx[o.Id.Data] = o
	}
	r.orgsByID = idx
	return idx, nil
}

func (r *mqlWorkos) userIndex() (map[string]*mqlWorkosUser, error) {
	r.indexLock.Lock()
	defer r.indexLock.Unlock()
	if r.usersByID != nil {
		return r.usersByID, nil
	}
	users := r.GetUsers()
	if users.Error != nil {
		return nil, users.Error
	}
	idx := make(map[string]*mqlWorkosUser, len(users.Data))
	for _, x := range users.Data {
		u := x.(*mqlWorkosUser)
		idx[u.Id.Data] = u
	}
	r.usersByID = idx
	return idx, nil
}

func (r *mqlWorkos) ssoConnectionIndex() (*orgScopedIndex, error) {
	r.indexLock.Lock()
	defer r.indexLock.Unlock()
	if r.ssoConnectionsIdx != nil {
		return r.ssoConnectionsIdx, nil
	}
	conns := r.GetSsoConnections()
	if conns.Error != nil {
		return nil, conns.Error
	}
	r.ssoConnectionsIdx = newOrgScopedIndex(conns.Data, func(x any) (string, string) {
		c := x.(*mqlWorkosSsoConnection)
		return c.Id.Data, c.cacheOrganizationID
	})
	return r.ssoConnectionsIdx, nil
}

func (r *mqlWorkos) directoryIndex() (*orgScopedIndex, error) {
	r.indexLock.Lock()
	defer r.indexLock.Unlock()
	if r.directoriesIdx != nil {
		return r.directoriesIdx, nil
	}
	dirs := r.GetDirectories()
	if dirs.Error != nil {
		return nil, dirs.Error
	}
	r.directoriesIdx = newOrgScopedIndex(dirs.Data, func(x any) (string, string) {
		d := x.(*mqlWorkosDirectory)
		return d.Id.Data, d.cacheOrganizationID
	})
	return r.directoriesIdx, nil
}

func (r *mqlWorkos) environmentRoleIndex() (map[string]*mqlWorkosRole, error) {
	r.indexLock.Lock()
	defer r.indexLock.Unlock()
	if r.envRolesBySlug != nil {
		return r.envRolesBySlug, nil
	}
	roles := r.GetEnvironmentRoles()
	if roles.Error != nil {
		return nil, roles.Error
	}
	r.envRolesBySlug = indexRolesBySlug(roles.Data)
	return r.envRolesBySlug, nil
}

func indexRolesBySlug(roles []any) map[string]*mqlWorkosRole {
	idx := make(map[string]*mqlWorkosRole, len(roles))
	for _, x := range roles {
		role := x.(*mqlWorkosRole)
		idx[role.Slug.Data] = role
	}
	return idx
}

func (r *mqlWorkos) id() (string, error) {
	return "workos", nil
}

func (r *mqlWorkos) organizations() ([]any, error) {
	orgs, err := client(r.MqlRuntime).ListOrganizations(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(orgs))
	for i := range orgs {
		org, err := newOrganization(r.MqlRuntime, &orgs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, org)
	}
	return res, nil
}

func (r *mqlWorkos) ssoConnections() ([]any, error) {
	return listSsoConnections(r.MqlRuntime)
}

func (r *mqlWorkos) directories() ([]any, error) {
	return listDirectories(r.MqlRuntime)
}

func (r *mqlWorkos) users() ([]any, error) {
	users, err := client(r.MqlRuntime).ListUsers(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(users))
	for i := range users {
		u, err := newUser(r.MqlRuntime, &users[i])
		if err != nil {
			return nil, err
		}
		res = append(res, u)
	}
	return res, nil
}

func (r *mqlWorkos) environmentRoles() ([]any, error) {
	roles, err := client(r.MqlRuntime).ListEnvironmentRoles(context.Background())
	if err != nil {
		return nil, err
	}
	return newRoles(r.MqlRuntime, roles)
}

func (r *mqlWorkos) webhookEndpoints() ([]any, error) {
	endpoints, err := client(r.MqlRuntime).ListWebhookEndpoints(context.Background())
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(endpoints))
	for i := range endpoints {
		endpoint, err := CreateResource(r.MqlRuntime, "workos.webhookEndpoint", webhookEndpointArgs(&endpoints[i]))
		if err != nil {
			return nil, err
		}
		res = append(res, endpoint)
	}
	return res, nil
}

func webhookEndpointArgs(e *connection.WebhookEndpoint) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData(e.ID),
		"id":        llx.StringData(e.ID),
		"urlHost":   llx.StringData(e.URLHost),
		"urlScheme": llx.StringData(e.URLScheme),
		"status":    llx.StringData(e.Status),
		"active":    llx.BoolData(e.Status == "enabled"),
		"events":    stringListData(e.Events),
		"createdAt": timeData(e.CreatedAt),
		"updatedAt": timeData(e.UpdatedAt),
	}
}

// newRoles creates role resources. A role's id is unique across the
// environment, so the environment roles an organization lists resolve to the
// same resources as the environment's own list.
func newRoles(runtime *plugin.Runtime, roles []connection.Role) ([]any, error) {
	res := make([]any, 0, len(roles))
	for i := range roles {
		r, err := CreateResource(runtime, "workos.role", roleArgs(&roles[i]))
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func roleArgs(r *connection.Role) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":             llx.StringData(r.ID),
		"id":               llx.StringData(r.ID),
		"slug":             llx.StringData(r.Slug),
		"name":             llx.StringData(r.Name),
		"description":      llx.StringData(strOrEmpty(r.Description)),
		"type":             llx.StringData(r.Type),
		"resourceTypeSlug": llx.StringData(strOrEmpty(r.ResourceTypeSlug)),
		"permissions":      stringListData(r.Permissions),
		"createdAt":        timeData(r.CreatedAt),
		"updatedAt":        timeData(r.UpdatedAt),
	}
}

// roleSlugs returns the slugs of a role assignment. The API returns the
// primary role in `role` and every role in `roles`; older responses carry
// only `role`.
func roleSlugs(role *connection.SlimRole, roles []connection.SlimRole) []string {
	seen := map[string]bool{}
	var res []string
	add := func(slug string) {
		if slug == "" || seen[slug] {
			return
		}
		seen[slug] = true
		res = append(res, slug)
	}
	for i := range roles {
		add(roles[i].Slug)
	}
	if role != nil {
		add(role.Slug)
	}
	return res
}

// rolesBySlug resolves role slugs through the organization's role list, which
// is fetched and indexed once per organization. Without an organization the
// environment roles are used.
func rolesBySlug(runtime *plugin.Runtime, organizationID string, slugs []string) ([]any, error) {
	if len(slugs) == 0 {
		return []any{}, nil
	}

	var bySlug map[string]*mqlWorkosRole
	if organizationID == "" {
		root, err := rootResource(runtime)
		if err != nil {
			return nil, err
		}
		if bySlug, err = root.environmentRoleIndex(); err != nil {
			return nil, err
		}
	} else {
		org, err := organizationByID(runtime, organizationID)
		if err != nil {
			return nil, err
		}
		if bySlug, err = org.roleIndex(); err != nil {
			return nil, err
		}
	}

	res := make([]any, 0, len(slugs))
	for _, slug := range slugs {
		role, ok := bySlug[slug]
		if !ok {
			return nil, fmt.Errorf("workos.role with slug %q not found in organization %q", slug, organizationID)
		}
		res = append(res, role)
	}
	return res, nil
}
