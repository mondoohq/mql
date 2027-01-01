// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"
	"strconv"

	v3 "github.com/exoscale/egoscale/v3"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// ---- roles ----

type mqlExoscaleIamRoleInternal struct {
	cachePolicy *v3.IAMPolicy
	// Assume role policy of the list record; nil when the list call did not
	// carry one.
	cacheAssumeRolePolicy *v3.IAMAssumeRolePolicy
}

func (r *mqlExoscale) iamRoles() ([]any, error) {
	res, err := conn(r.MqlRuntime).Client().ListIAMRoles(ctx())
	if err != nil {
		return nil, classifyError(err, "list-iam-roles")
	}
	out := make([]any, 0, len(res.IAMRoles))
	for _, role := range res.IAMRoles {
		m, err := CreateResource(r.MqlRuntime, "exoscale.iam.role", map[string]*llx.RawData{
			"__id":          llx.StringData("exoscale.iam.role/" + string(role.ID)),
			"id":            llx.StringData(string(role.ID)),
			"name":          llx.StringData(role.Name),
			"description":   llx.StringData(role.Description),
			"editable":      boolData(role.Editable),
			"labels":        labelData(role.Labels),
			"permissions":   stringArrayData(role.Permissions),
			"maxSessionTtl": llx.IntData(role.MaxSessionTtl),
		})
		if err != nil {
			return nil, err
		}
		m.(*mqlExoscaleIamRole).cachePolicy = role.Policy
		m.(*mqlExoscaleIamRole).cacheAssumeRolePolicy = role.AssumeRolePolicy
		out = append(out, m)
	}
	return out, nil
}

func (r *mqlExoscaleIamRole) policy() (*mqlExoscaleIamPolicy, error) {
	if r.cachePolicy == nil {
		nullResource(&r.Policy)
		return nil, nil
	}
	return newMqlExoscaleIamPolicy(r.MqlRuntime, "role/"+r.Id.Data, r.cachePolicy)
}

// assumeRolePolicyRules keeps the API order: rules are evaluated top to
// bottom. A list record without an assume role policy does not prove the role
// has none, so the role is read on its own before answering.
func (r *mqlExoscaleIamRole) assumeRolePolicyRules() ([]any, error) {
	p := r.cacheAssumeRolePolicy
	if p == nil {
		role, err := conn(r.MqlRuntime).Client().GetIAMRole(ctx(), v3.UUID(r.Id.Data))
		if err != nil {
			return nil, classifyError(err, "get-iam-role")
		}
		if role != nil {
			p = role.AssumeRolePolicy
		}
	}
	if p == nil {
		return []any{}, nil
	}
	return newMqlExoscaleIamPolicyRules(r.MqlRuntime, "assumeRole/"+r.Id.Data, p.Rules)
}

// apiKeys scans the listed API keys for the ones bound to this role.
func (r *mqlExoscaleIamRole) apiKeys() ([]any, error) {
	ns, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := ns.GetIamApiKeys()
	if list.Error != nil {
		return nil, list.Error
	}
	out := []any{}
	for _, k := range list.Data {
		if k.(*mqlExoscaleIamApiKey).cacheRoleID == r.Id.Data {
			out = append(out, k)
		}
	}
	return out, nil
}

// users scans the listed users for the ones who hold this role.
func (r *mqlExoscaleIamRole) users() ([]any, error) {
	ns, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := ns.GetIamUsers()
	if list.Error != nil {
		return nil, list.Error
	}
	out := []any{}
	for _, u := range list.Data {
		if u.(*mqlExoscaleIamUser).cacheRoleID == r.Id.Data {
			out = append(out, u)
		}
	}
	return out, nil
}

func roleByID(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlExoscaleIamRole]) (*mqlExoscaleIamRole, error) {
	if id == "" {
		nullResource(field)
		return nil, nil
	}
	ns, err := root(runtime)
	if err != nil {
		return nil, err
	}
	list := ns.GetIamRoles()
	if list.Error != nil {
		return nil, list.Error
	}
	if role, ok := pickOneByID(list.Data, id, func(r *mqlExoscaleIamRole) string { return r.Id.Data }); ok {
		return role, nil
	}
	nullResource(field)
	return nil, nil
}

// ---- policies ----

type mqlExoscaleIamPolicyInternal struct {
	owner string
	cache *v3.IAMPolicy
}

func (r *mqlExoscale) iamOrganizationPolicy() (*mqlExoscaleIamPolicy, error) {
	p, err := conn(r.MqlRuntime).Client().GetIAMOrganizationPolicy(ctx())
	if err != nil {
		return nil, classifyError(err, "get-iam-organization-policy")
	}
	if p == nil {
		nullResource(&r.IamOrganizationPolicy)
		return nil, nil
	}
	return newMqlExoscaleIamPolicy(r.MqlRuntime, "organization", p)
}

// newMqlExoscaleIamPolicy builds a policy owned by a role ("role/<id>") or by
// the organization ("organization"). The owner keys the cache entry.
func newMqlExoscaleIamPolicy(runtime *plugin.Runtime, owner string, p *v3.IAMPolicy) (*mqlExoscaleIamPolicy, error) {
	res, err := CreateResource(runtime, "exoscale.iam.policy", map[string]*llx.RawData{
		"__id":                   llx.StringData("exoscale.iam.policy/" + owner),
		"defaultServiceStrategy": llx.StringData(string(p.DefaultServiceStrategy)),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlExoscaleIamPolicy)
	m.owner = owner
	m.cache = p
	return m, nil
}

type mqlExoscaleIamPolicyServiceInternal struct {
	cacheRules []v3.IAMServicePolicyRule
	key        string
}

// services lists the per-service policies sorted by service name, so the
// order is stable across scans.
func (r *mqlExoscaleIamPolicy) services() ([]any, error) {
	if r.cache == nil {
		return []any{}, nil
	}
	names := make([]string, 0, len(r.cache.Services))
	for name := range r.cache.Services {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]any, 0, len(names))
	for _, name := range names {
		svc := r.cache.Services[name]
		key := r.owner + "/" + name
		res, err := CreateResource(r.MqlRuntime, "exoscale.iam.policy.service", map[string]*llx.RawData{
			"__id": llx.StringData("exoscale.iam.policy.service/" + key),
			"name": llx.StringData(name),
			"type": llx.StringData(string(svc.Type)),
		})
		if err != nil {
			return nil, err
		}
		m := res.(*mqlExoscaleIamPolicyService)
		m.cacheRules = svc.Rules
		m.key = key
		out = append(out, m)
	}
	return out, nil
}

// policyAllowsService reports whether the policy allows a service without
// restriction. known is false when rule expressions decide, or when the
// policy carries a value this code does not know: the caller then answers
// null instead of guessing.
func policyAllowsService(p *v3.IAMPolicy, service string) (allowed, known bool) {
	if p == nil {
		return false, false
	}
	if svc, ok := p.Services[service]; ok {
		switch svc.Type {
		case v3.IAMServicePolicyTypeAllow:
			return true, true
		case v3.IAMServicePolicyTypeDeny:
			return false, true
		default:
			return false, false
		}
	}
	switch p.DefaultServiceStrategy {
	case v3.IAMPolicyDefaultServiceStrategyAllow:
		return true, true
	case v3.IAMPolicyDefaultServiceStrategyDeny:
		return false, true
	default:
		return false, false
	}
}

// policyAllowsAllServices reports whether the policy allows every service
// without restriction. It answers only what the strategy and the service
// types settle on their own:
//   - a service of type deny is refused whatever the rest says: false
//   - default deny with no service policy refuses everything: false
//   - default allow with only allow services restricts nothing: true
//
// Everything else is unknown. A rules service can still allow every request
// (an expression that always matches), and a deny default can still cover
// every service by naming each one, so neither may read as restricted.
func policyAllowsAllServices(p *v3.IAMPolicy) (allowed, known bool) {
	if p == nil {
		return false, false
	}
	def := p.DefaultServiceStrategy
	if def != v3.IAMPolicyDefaultServiceStrategyAllow && def != v3.IAMPolicyDefaultServiceStrategyDeny {
		return false, false
	}
	onlyAllow := true
	for _, svc := range p.Services {
		switch svc.Type {
		case v3.IAMServicePolicyTypeDeny:
			return false, true
		case v3.IAMServicePolicyTypeAllow:
		default:
			onlyAllow = false
		}
	}
	if def == v3.IAMPolicyDefaultServiceStrategyDeny {
		if len(p.Services) == 0 {
			return false, true
		}
		return false, false
	}
	if onlyAllow {
		return true, true
	}
	return false, false
}

func (r *mqlExoscaleIamPolicy) allowsAllServices() (bool, error) {
	allowed, known := policyAllowsAllServices(r.cache)
	if !known {
		nullResource(&r.AllowsAllServices)
		return false, nil
	}
	return allowed, nil
}

func (r *mqlExoscaleIamPolicy) allowsIam() (bool, error) {
	allowed, known := policyAllowsService(r.cache, "iam")
	if !known {
		nullResource(&r.AllowsIam)
		return false, nil
	}
	return allowed, nil
}

// rules keeps the API order: rules are evaluated top to bottom.
func (r *mqlExoscaleIamPolicyService) rules() ([]any, error) {
	return newMqlExoscaleIamPolicyRules(r.MqlRuntime, r.key, r.cacheRules)
}

// newMqlExoscaleIamPolicyRules builds the rules of one rule list. The key
// names the list and, with the position, keys the cache entry.
func newMqlExoscaleIamPolicyRules(runtime *plugin.Runtime, key string, rules []v3.IAMServicePolicyRule) ([]any, error) {
	out := make([]any, 0, len(rules))
	for i, rule := range rules {
		res, err := CreateResource(runtime, "exoscale.iam.policy.rule", map[string]*llx.RawData{
			"__id":       llx.StringData("exoscale.iam.policy.rule/" + key + "/" + strconv.Itoa(i)),
			"action":     llx.StringData(string(rule.Action)),
			"expression": llx.StringData(rule.Expression),
			"resources":  stringArrayData(rule.Resources),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// ---- API keys ----

type mqlExoscaleIamApiKeyInternal struct {
	cacheRoleID string
}

func (r *mqlExoscale) iamApiKeys() ([]any, error) {
	res, err := conn(r.MqlRuntime).Client().ListAPIKeys(ctx())
	if err != nil {
		return nil, classifyError(err, "list-api-keys")
	}
	out := make([]any, 0, len(res.APIKeys))
	for _, k := range res.APIKeys {
		m, err := CreateResource(r.MqlRuntime, "exoscale.iam.apiKey", map[string]*llx.RawData{
			"__id":    llx.StringData("exoscale.iam.apiKey/" + k.Key),
			"key":     llx.StringData(k.Key),
			"name":    llx.StringData(k.Name),
			"created": timeData(k.CreatedAT),
		})
		if err != nil {
			return nil, err
		}
		m.(*mqlExoscaleIamApiKey).cacheRoleID = string(k.RoleID)
		out = append(out, m)
	}
	return out, nil
}

func (r *mqlExoscaleIamApiKey) role() (*mqlExoscaleIamRole, error) {
	return roleByID(r.MqlRuntime, r.cacheRoleID, &r.Role)
}

// ---- users ----

type mqlExoscaleIamUserInternal struct {
	cacheRoleID string
}

func (r *mqlExoscale) iamUsers() ([]any, error) {
	res, err := conn(r.MqlRuntime).Client().ListUsers(ctx())
	if err != nil {
		return nil, classifyError(err, "list-users")
	}
	out := make([]any, 0, len(res.Users))
	for _, u := range res.Users {
		m, err := CreateResource(r.MqlRuntime, "exoscale.iam.user", map[string]*llx.RawData{
			"__id":                    llx.StringData("exoscale.iam.user/" + string(u.ID)),
			"id":                      llx.StringData(string(u.ID)),
			"email":                   llx.StringData(u.Email),
			"pending":                 boolData(u.Pending),
			"sso":                     boolData(u.Sso),
			"twoFactorAuthentication": boolData(u.TwoFactorAuthentication),
		})
		if err != nil {
			return nil, err
		}
		if u.Role != nil {
			m.(*mqlExoscaleIamUser).cacheRoleID = string(u.Role.ID)
		}
		out = append(out, m)
	}
	return out, nil
}

func (r *mqlExoscaleIamUser) role() (*mqlExoscaleIamRole, error) {
	return roleByID(r.MqlRuntime, r.cacheRoleID, &r.Role)
}
