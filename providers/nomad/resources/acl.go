// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/hashicorp/nomad/api"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/nomad/connection"
)

// ---- policies ----

type mqlNomadAclPolicyInternal struct {
	detail       once[*api.ACLPolicy]
	jobNamespace string
	jobID        string
}

func (r *mqlNomadAclPolicy) id() (string, error) {
	return r.Name.Data, nil
}

func (r *mqlNomad) aclPolicies() ([]any, error) {
	policies, _, err := nomadClient(r.MqlRuntime).ACLPolicies().List(nil)
	if err != nil {
		return nil, connection.Classify(err)
	}
	sort.Slice(policies, func(i, j int) bool { return policies[i].Name < policies[j].Name })
	res := make([]any, 0, len(policies))
	for _, p := range policies {
		if p == nil {
			continue
		}
		args := map[string]*llx.RawData{
			"name":        llx.StringData(p.Name),
			"description": llx.StringData(p.Description),
			"jobGroup":    llx.StringData(""),
			"jobTask":     llx.StringData(""),
			"createIndex": llx.IntData(int64(p.CreateIndex)),
			"modifyIndex": llx.IntData(int64(p.ModifyIndex)),
		}
		if p.JobACL != nil {
			args["jobGroup"] = llx.StringData(p.JobACL.Group)
			args["jobTask"] = llx.StringData(p.JobACL.Task)
		}
		res2, err := CreateResource(r.MqlRuntime, "nomad.aclPolicy", args)
		if err != nil {
			return nil, err
		}
		policy := res2.(*mqlNomadAclPolicy)
		if p.JobACL != nil {
			policy.jobNamespace, policy.jobID = p.JobACL.Namespace, p.JobACL.JobID
		}
		res = append(res, policy)
	}
	return res, nil
}

func (r *mqlNomadAclPolicy) fetchDetail() (*api.ACLPolicy, error) {
	return r.detail.get(func() (*api.ACLPolicy, error) {
		p, _, err := nomadClient(r.MqlRuntime).ACLPolicies().Info(r.Name.Data, nil)
		if err != nil {
			return nil, connection.Classify(err)
		}
		return p, nil
	})
}

func (r *mqlNomadAclPolicy) rules() (string, error) {
	p, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	return p.Rules, nil
}

func (r *mqlNomadAclPolicy) writeScopes() ([]any, error) {
	p, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	scopes, err := connection.WriteScopes(p.Rules)
	if err != nil {
		return nil, llx.MalformedData(err)
	}
	return stringList(scopes), nil
}

func (r *mqlNomadAclPolicy) job() (*mqlNomadJob, error) {
	if r.jobID != "" {
		job, err := findJob(r.MqlRuntime, r.jobNamespace, r.jobID)
		if err != nil {
			return nil, err
		}
		if job != nil {
			return job, nil
		}
	}
	r.Job.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// policiesByName resolves policy names through the cached policy list. A name
// that matches no policy is skipped: Nomad lets a token or role name a policy
// that does not exist (yet), and it grants nothing.
func policiesByName(runtime *plugin.Runtime, names []string) ([]any, error) {
	root, err := rootNomad(runtime)
	if err != nil {
		return nil, err
	}
	byName, err := root.policiesByName.get(func() (map[string]*mqlNomadAclPolicy, error) {
		return indexList(root.GetAclPolicies(), func(p *mqlNomadAclPolicy) string { return p.Name.Data })
	})
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(names))
	for _, n := range names {
		if p, ok := byName[n]; ok {
			res = append(res, p)
		} else {
			log.Debug().Str("policy", n).Msg("nomad> ACL policy not found")
		}
	}
	return res, nil
}

func (r *mqlNomadAclPolicy) tokens() ([]any, error) {
	links, err := aclTokenLinks(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return nonNil(links.byPolicy[r.Name.Data]), nil
}

func (r *mqlNomadAclPolicy) roles() ([]any, error) {
	root, err := rootNomad(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	byPolicy, err := root.rolesByPolicy.get(func() (map[string][]any, error) {
		list := root.GetAclRoles()
		if list.Error != nil {
			return nil, list.Error
		}
		m := map[string][]any{}
		for _, item := range list.Data {
			role := item.(*mqlNomadAclRole)
			for _, name := range role.policyNames {
				m[name] = append(m[name], role)
			}
		}
		return m, nil
	})
	if err != nil {
		return nil, err
	}
	return nonNil(byPolicy[r.Name.Data]), nil
}

// ---- roles ----

type mqlNomadAclRoleInternal struct {
	policyNames []string
}

func (r *mqlNomadAclRole) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlNomad) aclRoles() ([]any, error) {
	roles, _, err := nomadClient(r.MqlRuntime).ACLRoles().List(nil)
	if err != nil {
		return nil, connection.Classify(err)
	}
	sort.Slice(roles, func(i, j int) bool { return roles[i].Name < roles[j].Name })
	res := make([]any, 0, len(roles))
	for _, role := range roles {
		if role == nil {
			continue
		}
		obj, err := CreateResource(r.MqlRuntime, "nomad.aclRole", map[string]*llx.RawData{
			"id":          llx.StringData(role.ID),
			"name":        llx.StringData(role.Name),
			"description": llx.StringData(role.Description),
			"createIndex": llx.IntData(int64(role.CreateIndex)),
			"modifyIndex": llx.IntData(int64(role.ModifyIndex)),
		})
		if err != nil {
			return nil, err
		}
		mqlRole := obj.(*mqlNomadAclRole)
		mqlRole.policyNames = rolePolicyNames(role.Policies)
		res = append(res, mqlRole)
	}
	return res, nil
}

func rolePolicyNames(links []*api.ACLRolePolicyLink) []string {
	names := make([]string, 0, len(links))
	for _, l := range links {
		if l != nil && l.Name != "" {
			names = append(names, l.Name)
		}
	}
	return names
}

func (r *mqlNomadAclRole) policies() ([]any, error) {
	return policiesByName(r.MqlRuntime, r.policyNames)
}

func (r *mqlNomadAclRole) tokens() ([]any, error) {
	links, err := aclTokenLinks(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return nonNil(links.byRole[r.Id.Data]), nil
}

// tokenLinks index the token list by the policies and roles each token
// links to, for the reverse edges of policies and roles.
type tokenLinks struct {
	byPolicy map[string][]any
	byRole   map[string][]any
}

func aclTokenLinks(runtime *plugin.Runtime) (*tokenLinks, error) {
	root, err := rootNomad(runtime)
	if err != nil {
		return nil, err
	}
	return root.tokenLinks.get(func() (*tokenLinks, error) {
		list := root.GetAclTokens()
		if list.Error != nil {
			return nil, list.Error
		}
		links := &tokenLinks{byPolicy: map[string][]any{}, byRole: map[string][]any{}}
		for _, item := range list.Data {
			tok := item.(*mqlNomadAclToken)
			for _, name := range tok.policyNames {
				links.byPolicy[name] = append(links.byPolicy[name], tok)
			}
			for _, id := range tok.roleIDs {
				links.byRole[id] = append(links.byRole[id], tok)
			}
		}
		return links, nil
	})
}

// ---- tokens ----

type mqlNomadAclTokenInternal struct {
	policyNames []string
	roleIDs     []string
}

func (r *mqlNomadAclToken) id() (string, error) {
	return r.AccessorId.Data, nil
}

func (r *mqlNomad) aclTokens() ([]any, error) {
	// The list endpoint returns stubs, which carry no secret ID. The detail
	// endpoint, which does, is never called.
	tokens, err := paginate(api.QueryOptions{}, nomadClient(r.MqlRuntime).ACLTokens().List)
	if err != nil {
		return nil, connection.Classify(err, llx.WithPermissions("management"))
	}
	sort.Slice(tokens, func(i, j int) bool { return tokens[i].AccessorID < tokens[j].AccessorID })
	res := make([]any, 0, len(tokens))
	for _, t := range tokens {
		if t == nil {
			continue
		}
		obj, err := CreateResource(r.MqlRuntime, "nomad.aclToken", tokenArgs(t))
		if err != nil {
			return nil, err
		}
		tok := obj.(*mqlNomadAclToken)
		tok.policyNames = t.Policies
		for _, link := range t.Roles {
			if link != nil && link.ID != "" {
				tok.roleIDs = append(tok.roleIDs, link.ID)
			}
		}
		res = append(res, tok)
	}
	return res, nil
}

func tokenArgs(t *api.ACLTokenListStub) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"accessorId":  llx.StringData(t.AccessorID),
		"name":        llx.StringData(t.Name),
		"type":        llx.StringData(t.Type),
		"global":      llx.BoolData(t.Global),
		"createdAt":   llx.TimeDataPtr(timePtr(t.CreateTime)),
		"expiresAt":   llx.TimeDataPtr(t.ExpirationTime),
		"createIndex": llx.IntData(int64(t.CreateIndex)),
		"modifyIndex": llx.IntData(int64(t.ModifyIndex)),
	}
}

func (r *mqlNomadAclToken) policies() ([]any, error) {
	return policiesByName(r.MqlRuntime, r.policyNames)
}

func (r *mqlNomadAclToken) roles() ([]any, error) {
	if len(r.roleIDs) == 0 {
		return []any{}, nil
	}
	root, err := rootNomad(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	byID, err := root.rolesByID.get(func() (map[string]*mqlNomadAclRole, error) {
		return indexList(root.GetAclRoles(), func(role *mqlNomadAclRole) string { return role.Id.Data })
	})
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(r.roleIDs))
	for _, id := range r.roleIDs {
		if role, ok := byID[id]; ok {
			res = append(res, role)
		}
	}
	return res, nil
}

// ---- auth methods ----

type mqlNomadAclAuthMethodInternal struct {
	detail once[*authMethodDetail]
}

// authMethodDetail is what the provider keeps of an auth method: the fields
// below read from it. The OIDC client secret and client assertion of the
// config are never kept, only whether a secret is set.
type authMethodDetail struct {
	tokenLocality       string
	tokenNameFormat     string
	maxTokenTTL         time.Duration
	createTime          time.Time
	modifyTime          time.Time
	oidcDiscoveryURL    string
	oidcClientID        string
	oidcClientSecretSet bool
	oidcPkceEnabled     bool
	oidcScopes          []string
	jwksURL             string
	boundAudiences      []string
	boundIssuers        []string
	allowedRedirectURIs []string
	signingAlgs         []string
	claimMappings       map[string]string
	listClaimMappings   map[string]string
}

func decodeAuthMethodDetail(m *api.ACLAuthMethod) *authMethodDetail {
	d := &authMethodDetail{
		tokenLocality:   m.TokenLocality,
		tokenNameFormat: m.TokenNameFormat,
		maxTokenTTL:     m.MaxTokenTTL,
		createTime:      m.CreateTime,
		modifyTime:      m.ModifyTime,
	}
	if c := m.Config; c != nil {
		d.oidcDiscoveryURL = c.OIDCDiscoveryURL
		d.oidcClientID = c.OIDCClientID
		d.oidcClientSecretSet = c.OIDCClientSecret != ""
		d.oidcPkceEnabled = c.OIDCEnablePKCE
		d.oidcScopes = c.OIDCScopes
		d.jwksURL = c.JWKSURL
		d.boundAudiences = c.BoundAudiences
		d.boundIssuers = c.BoundIssuer
		d.allowedRedirectURIs = c.AllowedRedirectURIs
		d.signingAlgs = c.SigningAlgs
		d.claimMappings = c.ClaimMappings
		d.listClaimMappings = c.ListClaimMappings
	}
	return d
}

func (r *mqlNomadAclAuthMethod) id() (string, error) {
	return r.Name.Data, nil
}

func (r *mqlNomad) aclAuthMethods() ([]any, error) {
	methods, _, err := nomadClient(r.MqlRuntime).ACLAuthMethods().List(nil)
	if err != nil {
		return nil, connection.Classify(err)
	}
	sort.Slice(methods, func(i, j int) bool { return methods[i].Name < methods[j].Name })
	res := make([]any, 0, len(methods))
	for _, m := range methods {
		if m == nil {
			continue
		}
		obj, err := CreateResource(r.MqlRuntime, "nomad.aclAuthMethod", map[string]*llx.RawData{
			"name":      llx.StringData(m.Name),
			"type":      llx.StringData(m.Type),
			"isDefault": llx.BoolData(m.Default),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// fetchDetail reads the auth method. Its config can hold the OIDC client
// secret; nothing below returns it, only whether it is set.
func (r *mqlNomadAclAuthMethod) fetchDetail() (*authMethodDetail, error) {
	return r.detail.get(func() (*authMethodDetail, error) {
		m, _, err := nomadClient(r.MqlRuntime).ACLAuthMethods().Get(r.Name.Data, nil)
		if err != nil {
			return nil, connection.Classify(err, llx.WithPermissions("management"))
		}
		if m == nil {
			return nil, fmt.Errorf("nomad.aclAuthMethod %q returned no data", r.Name.Data)
		}
		return decodeAuthMethodDetail(m), nil
	})
}

func (r *mqlNomadAclAuthMethod) tokenLocality() (string, error) {
	m, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	return m.tokenLocality, nil
}

func (r *mqlNomadAclAuthMethod) tokenNameFormat() (string, error) {
	m, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	return m.tokenNameFormat, nil
}

func (r *mqlNomadAclAuthMethod) maxTokenTtlSeconds() (int64, error) {
	m, err := r.fetchDetail()
	if err != nil {
		return 0, err
	}
	return seconds(m.maxTokenTTL), nil
}

func (r *mqlNomadAclAuthMethod) createdAt() (*time.Time, error) {
	m, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return timePtr(m.createTime), nil
}

func (r *mqlNomadAclAuthMethod) updatedAt() (*time.Time, error) {
	m, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return timePtr(m.modifyTime), nil
}

func (r *mqlNomadAclAuthMethod) oidcDiscoveryUrl() (string, error) {
	c, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	return c.oidcDiscoveryURL, nil
}

func (r *mqlNomadAclAuthMethod) oidcClientId() (string, error) {
	c, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	return c.oidcClientID, nil
}

func (r *mqlNomadAclAuthMethod) oidcClientSecretSet() (bool, error) {
	m, err := r.fetchDetail()
	if err != nil {
		return false, err
	}
	return m.oidcClientSecretSet, nil
}

func (r *mqlNomadAclAuthMethod) oidcPkceEnabled() (bool, error) {
	c, err := r.fetchDetail()
	if err != nil {
		return false, err
	}
	return c.oidcPkceEnabled, nil
}

func (r *mqlNomadAclAuthMethod) oidcScopes() ([]any, error) {
	c, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringList(c.oidcScopes), nil
}

func (r *mqlNomadAclAuthMethod) jwksUrl() (string, error) {
	c, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	return c.jwksURL, nil
}

func (r *mqlNomadAclAuthMethod) boundAudiences() ([]any, error) {
	c, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringList(c.boundAudiences), nil
}

func (r *mqlNomadAclAuthMethod) boundIssuers() ([]any, error) {
	c, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringList(c.boundIssuers), nil
}

func (r *mqlNomadAclAuthMethod) allowedRedirectUris() ([]any, error) {
	c, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringList(c.allowedRedirectURIs), nil
}

func (r *mqlNomadAclAuthMethod) signingAlgs() ([]any, error) {
	c, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringList(c.signingAlgs), nil
}

func (r *mqlNomadAclAuthMethod) claimMappings() (map[string]any, error) {
	c, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringMap(c.claimMappings), nil
}

func (r *mqlNomadAclAuthMethod) listClaimMappings() (map[string]any, error) {
	c, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return stringMap(c.listClaimMappings), nil
}

func (r *mqlNomadAclAuthMethod) bindingRules() ([]any, error) {
	root, err := rootNomad(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := root.GetAclBindingRules()
	if list.Error != nil {
		return nil, list.Error
	}
	res := []any{}
	for _, b := range list.Data {
		if b.(*mqlNomadAclBindingRule).authMethodName == r.Name.Data {
			res = append(res, b)
		}
	}
	return res, nil
}

// ---- binding rules ----

type mqlNomadAclBindingRuleInternal struct {
	detail         once[*api.ACLBindingRule]
	authMethodName string
}

func (r *mqlNomadAclBindingRule) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlNomad) aclBindingRules() ([]any, error) {
	rules, _, err := nomadClient(r.MqlRuntime).ACLBindingRules().List(nil)
	if err != nil {
		return nil, connection.Classify(err, llx.WithPermissions("management"))
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	res := make([]any, 0, len(rules))
	for _, b := range rules {
		if b == nil {
			continue
		}
		obj, err := CreateResource(r.MqlRuntime, "nomad.aclBindingRule", map[string]*llx.RawData{
			"id":          llx.StringData(b.ID),
			"description": llx.StringData(b.Description),
		})
		if err != nil {
			return nil, err
		}
		rule := obj.(*mqlNomadAclBindingRule)
		rule.authMethodName = b.AuthMethod
		res = append(res, rule)
	}
	return res, nil
}

func (r *mqlNomadAclBindingRule) fetchDetail() (*api.ACLBindingRule, error) {
	return r.detail.get(func() (*api.ACLBindingRule, error) {
		b, _, err := nomadClient(r.MqlRuntime).ACLBindingRules().Get(r.Id.Data, nil)
		if err != nil {
			return nil, connection.Classify(err, llx.WithPermissions("management"))
		}
		return b, nil
	})
}

func (r *mqlNomadAclBindingRule) authMethod() (*mqlNomadAclAuthMethod, error) {
	if r.authMethodName != "" {
		root, err := rootNomad(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		byName, err := root.authMethodsByName.get(func() (map[string]*mqlNomadAclAuthMethod, error) {
			return indexList(root.GetAclAuthMethods(), func(m *mqlNomadAclAuthMethod) string { return m.Name.Data })
		})
		if err != nil {
			return nil, err
		}
		if method, ok := byName[r.authMethodName]; ok {
			return method, nil
		}
	}
	r.AuthMethod.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlNomadAclBindingRule) selector() (string, error) {
	b, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	return b.Selector, nil
}

func (r *mqlNomadAclBindingRule) bindType() (string, error) {
	b, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	return b.BindType, nil
}

func (r *mqlNomadAclBindingRule) bindName() (string, error) {
	b, err := r.fetchDetail()
	if err != nil {
		return "", err
	}
	return b.BindName, nil
}

func (r *mqlNomadAclBindingRule) createdAt() (*time.Time, error) {
	b, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return timePtr(b.CreateTime), nil
}

func (r *mqlNomadAclBindingRule) updatedAt() (*time.Time, error) {
	b, err := r.fetchDetail()
	if err != nil {
		return nil, err
	}
	return timePtr(b.ModifyTime), nil
}

func initNomadAclPolicy(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	name, ok := stringArg(args, "name")
	if !ok {
		return nil, nil, errors.New("nomad.aclPolicy requires a name")
	}
	root, err := rootNomad(runtime)
	if err != nil {
		return nil, nil, err
	}
	list := root.GetAclPolicies()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, item := range list.Data {
		if policy := item.(*mqlNomadAclPolicy); policy.Name.Data == name {
			return nil, policy, nil
		}
	}
	return nil, nil, fmt.Errorf("nomad.aclPolicy with name %q not found", name)
}

func initNomadAclRole(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, hasID := stringArg(args, "id")
	name, hasName := stringArg(args, "name")
	if !hasID && !hasName {
		return nil, nil, errors.New("nomad.aclRole requires an id or a name")
	}
	root, err := rootNomad(runtime)
	if err != nil {
		return nil, nil, err
	}
	list := root.GetAclRoles()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, item := range list.Data {
		role := item.(*mqlNomadAclRole)
		if roleMatches(role.Id.Data, role.Name.Data, id, name) {
			return nil, role, nil
		}
	}
	if hasID {
		return nil, nil, fmt.Errorf("nomad.aclRole with id %q not found", id)
	}
	return nil, nil, fmt.Errorf("nomad.aclRole with name %q not found", name)
}

// roleMatches reports whether a role is the one an init asked for. Both
// arguments must agree when both are given; role names are unique in Nomad,
// so a name alone selects at most one role.
func roleMatches(roleID, roleName, id, name string) bool {
	if id != "" && roleID != id {
		return false
	}
	if name != "" && roleName != name {
		return false
	}
	return true
}

func initNomadAclToken(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	accessorID, ok := stringArg(args, "accessorId")
	if !ok {
		return nil, nil, errors.New("nomad.aclToken requires an accessorId")
	}
	root, err := rootNomad(runtime)
	if err != nil {
		return nil, nil, err
	}
	list := root.GetAclTokens()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, item := range list.Data {
		if token := item.(*mqlNomadAclToken); token.AccessorId.Data == accessorID {
			return nil, token, nil
		}
	}
	return nil, nil, fmt.Errorf("nomad.aclToken with accessorId %q not found", accessorID)
}
