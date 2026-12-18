// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/doppler/connection"
	"go.mondoo.com/mql/types"
)

// --- API records ----------------------------------------------------------

type projectRecord struct {
	ID          string          `json:"id"`
	Slug        string          `json:"slug"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	CreatedAt   connection.Time `json:"created_at"`
}

type environmentRecord struct {
	ID              string          `json:"id"`
	Slug            string          `json:"slug"`
	Name            string          `json:"name"`
	PersonalConfigs *bool           `json:"personal_configs"`
	CreatedAt       connection.Time `json:"created_at"`
	InitialFetchAt  connection.Time `json:"initial_fetch_at"`
}

// envSlug returns the environment slug. The API documents it as id; newer
// responses may carry slug as well.
func (e *environmentRecord) envSlug() string {
	if e.Slug != "" {
		return e.Slug
	}
	return e.ID
}

type configInherit struct {
	Project string `json:"project"`
	Config  string `json:"config"`
}

type configRecord struct {
	Name           string          `json:"name"`
	Root           bool            `json:"root"`
	Locked         bool            `json:"locked"`
	Inheritable    *bool           `json:"inheritable"`
	Inherits       []configInherit `json:"inherits"`
	CreatedAt      connection.Time `json:"created_at"`
	InitialFetchAt connection.Time `json:"initial_fetch_at"`
	LastFetchAt    connection.Time `json:"last_fetch_at"`
	Environment    string          `json:"environment"`
	Project        string          `json:"project"`
}

type serviceTokenRecord struct {
	Slug      string          `json:"slug"`
	Name      string          `json:"name"`
	Access    *string         `json:"access"`
	CreatedAt connection.Time `json:"created_at"`
	ExpiresAt connection.Time `json:"expires_at"`
}

type memberRoleRecord struct {
	Role                  *roleRef `json:"role"`
	AccessAllEnvironments bool     `json:"access_all_environments"`
	Environments          []string `json:"environments"`
	Configs               []string `json:"configs"`
}

type projectMemberRecord struct {
	Type                  string             `json:"type"`
	Slug                  string             `json:"slug"`
	Role                  *roleRef           `json:"role"`
	AccessAllEnvironments bool               `json:"access_all_environments"`
	Environments          []string           `json:"environments"`
	Roles                 []memberRoleRecord `json:"roles"`
}

// rolesDict renders every role assignment of a member for the roles field.
func (m *projectMemberRecord) rolesDict() []any {
	res := make([]any, 0, len(m.Roles))
	for _, r := range m.Roles {
		identifier := ""
		if r.Role != nil {
			identifier = r.Role.Identifier
		}
		res = append(res, map[string]any{
			"role":                  identifier,
			"accessAllEnvironments": r.AccessAllEnvironments,
			"environments":          strSliceToAny(r.Environments),
			"configs":               strSliceToAny(r.Configs),
		})
	}
	return res
}

// --- projects -------------------------------------------------------------

func (r *mqlDoppler) projects() ([]any, error) {
	conn := dopplerConn(r.MqlRuntime)
	records, err := connection.GetPages[projectRecord](context.Background(), conn, "/v3/projects", nil, "projects", 0)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(records))
	for i := range records {
		p, err := newProject(r.MqlRuntime, &records[i])
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}

func newProject(runtime *plugin.Runtime, rec *projectRecord) (*mqlDopplerProject, error) {
	slug := rec.Slug
	if slug == "" {
		slug = rec.ID
	}
	obj, err := CreateResource(runtime, "doppler.project", map[string]*llx.RawData{
		"__id":        llx.StringData("doppler.project/" + slug),
		"id":          llx.StringData(rec.ID),
		"slug":        llx.StringData(slug),
		"name":        llx.StringData(rec.Name),
		"description": llx.StringData(rec.Description),
		"createdAt":   llx.TimeDataPtr(rec.CreatedAt.Ptr()),
	})
	if err != nil {
		return nil, err
	}
	return obj.(*mqlDopplerProject), nil
}

func initDopplerProject(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	slug := argString(args, "slug")
	if slug == "" {
		return nil, nil, errors.New("doppler.project requires a slug")
	}
	p, err := findProject(runtime, slug)
	if errors.Is(err, errNotFound) {
		return nil, nil, fmt.Errorf("doppler.project with slug %q not found", slug)
	}
	if err != nil {
		return nil, nil, err
	}
	return nil, p, nil
}

func (p *mqlDopplerProject) id() (string, error) {
	return "doppler.project/" + p.Slug.Data, nil
}

func (p *mqlDopplerProject) environments() ([]any, error) {
	var resp struct {
		Environments []environmentRecord `json:"environments"`
	}
	q := url.Values{"project": {p.Slug.Data}}
	if err := dopplerConn(p.MqlRuntime).Get(context.Background(), "/v3/environments", q, &resp); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(resp.Environments))
	for i := range resp.Environments {
		e := resp.Environments[i]
		slug := e.envSlug()
		obj, err := CreateResource(p.MqlRuntime, "doppler.environment", map[string]*llx.RawData{
			"__id":                   llx.StringData(fmt.Sprintf("doppler.environment/%s/%s", p.Slug.Data, slug)),
			"slug":                   llx.StringData(slug),
			"name":                   llx.StringData(e.Name),
			"personalConfigsEnabled": llx.BoolDataPtr(e.PersonalConfigs),
			"createdAt":              llx.TimeDataPtr(e.CreatedAt.Ptr()),
			"initialFetchAt":         llx.TimeDataPtr(e.InitialFetchAt.Ptr()),
		})
		if err != nil {
			return nil, err
		}
		env := obj.(*mqlDopplerEnvironment)
		env.parent = p
		res = append(res, env)
	}
	return res, nil
}

func (p *mqlDopplerProject) configs() ([]any, error) {
	return p.listConfigs(url.Values{"project": {p.Slug.Data}})
}

func (p *mqlDopplerProject) listConfigs(q url.Values) ([]any, error) {
	conn := dopplerConn(p.MqlRuntime)
	records, err := connection.GetPages[configRecord](context.Background(), conn, "/v3/configs", q, "configs", 0)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(records))
	for i := range records {
		c, err := newConfig(p, &records[i])
		if err != nil {
			return nil, err
		}
		res = append(res, c)
	}
	return res, nil
}

func newConfig(p *mqlDopplerProject, rec *configRecord) (*mqlDopplerConfig, error) {
	obj, err := CreateResource(p.MqlRuntime, "doppler.config", map[string]*llx.RawData{
		"__id":           llx.StringData(fmt.Sprintf("doppler.config/%s/%s", p.Slug.Data, rec.Name)),
		"projectSlug":    llx.StringData(p.Slug.Data),
		"name":           llx.StringData(rec.Name),
		"root":           llx.BoolData(rec.Root),
		"locked":         llx.BoolData(rec.Locked),
		"inheritable":    llx.BoolDataPtr(rec.Inheritable),
		"createdAt":      llx.TimeDataPtr(rec.CreatedAt.Ptr()),
		"initialFetchAt": llx.TimeDataPtr(rec.InitialFetchAt.Ptr()),
		"lastFetchAt":    llx.TimeDataPtr(rec.LastFetchAt.Ptr()),
	})
	if err != nil {
		return nil, err
	}
	c := obj.(*mqlDopplerConfig)
	c.parent = p
	c.envSlug = rec.Environment
	c.inheritsRefs = rec.Inherits
	return c, nil
}

func (p *mqlDopplerProject) members() ([]any, error) {
	conn := dopplerConn(p.MqlRuntime)
	q := url.Values{"project": {p.Slug.Data}}
	records, err := connection.GetPages[projectMemberRecord](context.Background(), conn, "/v3/projects/project/members", q, "members", 0)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(records))
	for i := range records {
		m := records[i]
		obj, err := CreateResource(p.MqlRuntime, "doppler.projectMember", map[string]*llx.RawData{
			"__id":                  llx.StringData(fmt.Sprintf("doppler.projectMember/%s/%s/%s", p.Slug.Data, m.Type, m.Slug)),
			"type":                  llx.StringData(m.Type),
			"slug":                  llx.StringData(m.Slug),
			"accessAllEnvironments": llx.BoolData(m.AccessAllEnvironments),
			"roles":                 llx.ArrayData(m.rolesDict(), types.Dict),
		})
		if err != nil {
			return nil, err
		}
		member := obj.(*mqlDopplerProjectMember)
		member.parent = p
		if m.Role != nil {
			member.roleID = m.Role.Identifier
		}
		member.envSlugs = m.Environments
		res = append(res, member)
	}
	return res, nil
}

// mqlDopplerProjectInternal indexes the project's environments and configs.
type mqlDopplerProjectInternal struct {
	envsBySlug    keyIndex[*mqlDopplerEnvironment]
	configsByName keyIndex[*mqlDopplerConfig]
}

// findEnvironment resolves an environment of the project by slug.
func (p *mqlDopplerProject) findEnvironment(slug string) (*mqlDopplerEnvironment, error) {
	return p.envsBySlug.find(p.GetEnvironments, func(e *mqlDopplerEnvironment) []string {
		return []string{e.Slug.Data}
	}, slug)
}

// findConfig resolves a config of the project by name.
func (p *mqlDopplerProject) findConfig(name string) (*mqlDopplerConfig, error) {
	return p.configsByName.find(p.GetConfigs, func(c *mqlDopplerConfig) []string {
		return []string{c.Name.Data}
	}, name)
}

// findConfigByRef resolves a config named by project (slug or id) and config
// name. It returns errNotFound when either does not exist.
func findConfigByRef(runtime *plugin.Runtime, project, config string) (*mqlDopplerConfig, error) {
	if project == "" || config == "" {
		return nil, errNotFound
	}
	p, err := findProject(runtime, project)
	if err != nil {
		return nil, err
	}
	return p.findConfig(config)
}

// --- environments ---------------------------------------------------------

type mqlDopplerEnvironmentInternal struct {
	parent *mqlDopplerProject
}

func (e *mqlDopplerEnvironment) id() (string, error) {
	return e.__id, nil
}

func (e *mqlDopplerEnvironment) project() (*mqlDopplerProject, error) {
	return e.parent, nil
}

func (e *mqlDopplerEnvironment) configs() ([]any, error) {
	all := e.parent.GetConfigs()
	if all.Error != nil {
		return nil, all.Error
	}
	res := []any{}
	for _, it := range all.Data {
		c := it.(*mqlDopplerConfig)
		if c.envSlug == e.Slug.Data {
			res = append(res, c)
		}
	}
	return res, nil
}

// --- configs --------------------------------------------------------------

type mqlDopplerConfigInternal struct {
	parent       *mqlDopplerProject
	envSlug      string
	inheritsRefs []configInherit
}

func initDopplerConfig(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	project := argString(args, "projectSlug")
	name := argString(args, "name")
	if project == "" || name == "" {
		return nil, nil, errors.New("doppler.config requires projectSlug and name")
	}
	c, err := findConfigByRef(runtime, project, name)
	if errors.Is(err, errNotFound) {
		return nil, nil, fmt.Errorf("doppler.config %q in project %q not found", name, project)
	}
	if err != nil {
		return nil, nil, err
	}
	return nil, c, nil
}

func (c *mqlDopplerConfig) id() (string, error) {
	return c.__id, nil
}

func (c *mqlDopplerConfig) project() (*mqlDopplerProject, error) {
	return c.parent, nil
}

func (c *mqlDopplerConfig) environment() (*mqlDopplerEnvironment, error) {
	env, err := c.parent.findEnvironment(c.envSlug)
	if errors.Is(err, errNotFound) {
		c.Environment.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return env, err
}

func (c *mqlDopplerConfig) inherits() ([]any, error) {
	res := []any{}
	for _, ref := range c.inheritsRefs {
		parent, err := findConfigByRef(c.MqlRuntime, ref.Project, ref.Config)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		res = append(res, parent)
	}
	return res, nil
}

func (c *mqlDopplerConfig) query() url.Values {
	return url.Values{"project": {c.parent.Slug.Data}, "config": {c.Name.Data}}
}

func (c *mqlDopplerConfig) secrets() ([]any, error) {
	// The names endpoint is the only secrets endpoint that does not return
	// values. Dynamic secrets stay excluded: including them issues leases.
	q := c.query()
	q.Set("include_dynamic_secrets", "false")
	q.Set("include_managed_secrets", "true")
	var resp struct {
		Names []string `json:"names"`
	}
	if err := dopplerConn(c.MqlRuntime).Get(context.Background(), "/v3/configs/config/secrets/names", q, &resp); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(resp.Names))
	for _, name := range resp.Names {
		obj, err := CreateResource(c.MqlRuntime, "doppler.secret", map[string]*llx.RawData{
			"__id": llx.StringData(fmt.Sprintf("doppler.secret/%s/%s/%s", c.parent.Slug.Data, c.Name.Data, name)),
			"name": llx.StringData(name),
		})
		if err != nil {
			return nil, err
		}
		s := obj.(*mqlDopplerSecret)
		s.parent = c
		res = append(res, s)
	}
	return res, nil
}

func (c *mqlDopplerConfig) serviceTokens() ([]any, error) {
	var resp struct {
		Tokens []serviceTokenRecord `json:"tokens"`
	}
	if err := dopplerConn(c.MqlRuntime).Get(context.Background(), "/v3/configs/config/tokens", c.query(), &resp); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(resp.Tokens))
	for i := range resp.Tokens {
		t := resp.Tokens[i]
		obj, err := CreateResource(c.MqlRuntime, "doppler.serviceToken", map[string]*llx.RawData{
			"__id":      llx.StringData(fmt.Sprintf("doppler.serviceToken/%s/%s/%s", c.parent.Slug.Data, c.Name.Data, t.Slug)),
			"slug":      llx.StringData(t.Slug),
			"name":      llx.StringData(t.Name),
			"access":    llx.StringDataPtr(t.Access),
			"createdAt": llx.TimeDataPtr(t.CreatedAt.Ptr()),
			"expiresAt": llx.TimeDataPtr(t.ExpiresAt.Ptr()),
		})
		if err != nil {
			return nil, err
		}
		tok := obj.(*mqlDopplerServiceToken)
		tok.parent = c
		res = append(res, tok)
	}
	return res, nil
}

func (c *mqlDopplerConfig) trustedIps() ([]any, error) {
	var resp struct {
		IPs []string `json:"ips"`
	}
	if err := dopplerConn(c.MqlRuntime).Get(context.Background(), "/v3/configs/config/trusted_ips", c.query(), &resp); err != nil {
		return nil, err
	}
	return strSliceToAny(resp.IPs), nil
}

// --- secrets and service tokens -------------------------------------------

type mqlDopplerSecretInternal struct {
	parent *mqlDopplerConfig
}

func (s *mqlDopplerSecret) id() (string, error) {
	return s.__id, nil
}

func (s *mqlDopplerSecret) config() (*mqlDopplerConfig, error) {
	return s.parent, nil
}

type mqlDopplerServiceTokenInternal struct {
	parent *mqlDopplerConfig
}

func (t *mqlDopplerServiceToken) id() (string, error) {
	return t.__id, nil
}

func (t *mqlDopplerServiceToken) config() (*mqlDopplerConfig, error) {
	return t.parent, nil
}

// --- project members ------------------------------------------------------

type mqlDopplerProjectMemberInternal struct {
	parent   *mqlDopplerProject
	roleID   string
	envSlugs []string
}

func (m *mqlDopplerProjectMember) id() (string, error) {
	return m.__id, nil
}

func (m *mqlDopplerProjectMember) project() (*mqlDopplerProject, error) {
	return m.parent, nil
}

func (m *mqlDopplerProjectMember) role() (*mqlDopplerProjectRole, error) {
	if m.roleID == "" {
		m.Role.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	role, err := findProjectRole(m.MqlRuntime, m.roleID)
	if errors.Is(err, errNotFound) {
		m.Role.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return role, err
}

func (m *mqlDopplerProjectMember) environments() ([]any, error) {
	res := []any{}
	for _, slug := range m.envSlugs {
		env, err := m.parent.findEnvironment(slug)
		if errors.Is(err, errNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		res = append(res, env)
	}
	return res, nil
}

func (m *mqlDopplerProjectMember) user() (*mqlDopplerWorkplaceUser, error) {
	if m.Type.Data != "workplace_user" {
		m.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	u, err := findUser(m.MqlRuntime, m.Slug.Data)
	if errors.Is(err, errNotFound) {
		m.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return u, err
}

func (m *mqlDopplerProjectMember) group() (*mqlDopplerGroup, error) {
	if m.Type.Data != "group" {
		m.Group.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	g, err := findGroup(m.MqlRuntime, m.Slug.Data)
	if errors.Is(err, errNotFound) {
		m.Group.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return g, err
}

func (m *mqlDopplerProjectMember) serviceAccount() (*mqlDopplerServiceAccount, error) {
	if m.Type.Data != "service_account" {
		m.ServiceAccount.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	sa, err := findServiceAccount(m.MqlRuntime, m.Slug.Data)
	if errors.Is(err, errNotFound) {
		m.ServiceAccount.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return sa, err
}
