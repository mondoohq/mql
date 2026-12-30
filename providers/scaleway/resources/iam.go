// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"
	"strings"
	"time"

	iam "github.com/scaleway/scaleway-sdk-go/api/iam/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/sshutil"
	"go.mondoo.com/mql/types"
)

func iamAPI(runtime *plugin.Runtime) *iam.API {
	return iam.NewAPI(conn(runtime).Client())
}

// ---- users ----

func (r *mqlScaleway) iamUsers() ([]any, error) {
	orgID := conn(r.MqlRuntime).OrganizationID()
	resp, err := iamAPI(r.MqlRuntime).ListUsers(&iam.ListUsersRequest{
		OrganizationID: &orgID,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permIAMReadOnly)
	}
	out := make([]any, 0, len(resp.Users))
	for _, u := range resp.Users {
		if u == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.iam.user", userArgs(u))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func userArgs(u *iam.User) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData("scaleway.iam.user/" + u.ID),
		"id":          llx.StringData(u.ID),
		"email":       llx.StringData(u.Email),
		"username":    llx.StringData(u.Username),
		"firstName":   llx.StringData(u.FirstName),
		"lastName":    llx.StringData(u.LastName),
		"type":        llx.StringData(enumString(u.Type)),
		"mfaEnabled":  llx.BoolData(u.Mfa),
		"locked":      llx.BoolData(u.Locked),
		"deletable":   llx.BoolData(u.Deletable),
		"locale":      llx.StringData(u.Locale),
		"tags":        llx.ArrayData(tagsToAny(u.Tags), types.String),
		"createdAt":   llx.TimeDataPtr(u.CreatedAt),
		"updatedAt":   llx.TimeDataPtr(u.UpdatedAt),
		"lastLoginAt": llx.TimeDataPtr(u.LastLoginAt),
	}
}

func (r *mqlScalewayIamUser) organization() (*mqlScalewayOrganization, error) {
	return organizationResource(r.MqlRuntime)
}

func (r *mqlScalewayIamUser) apiKeys() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	keys := rt.GetIamApiKeys()
	if keys.Error != nil {
		return nil, keys.Error
	}
	return filterList(keys.Data, func(k *mqlScalewayIamApiKey) bool { return k.cacheUserID == r.Id.Data }), nil
}

func (r *mqlScalewayIamUser) groups() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	groups := rt.GetIamGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	return filterList(groups.Data, func(g *mqlScalewayIamGroup) bool { return slices.Contains(g.cacheUserIDs, r.Id.Data) }), nil
}

func (r *mqlScalewayIamUser) policies() ([]any, error) {
	return policiesWhere(r.MqlRuntime, func(p *mqlScalewayIamPolicy) bool { return p.cacheUserID == r.Id.Data })
}

func (r *mqlScalewayIamUser) effectivePolicies() ([]any, error) {
	groups := r.GetGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	memberOf := groupIDs(groups.Data)
	return policiesWhere(r.MqlRuntime, func(p *mqlScalewayIamPolicy) bool {
		return policyApplies(p.cacheUserID, p.cacheGroupID, r.Id.Data, memberOf)
	})
}

// ---- API keys ----

type mqlScalewayIamApiKeyInternal struct {
	cacheUserID           string
	cacheApplicationID    string
	cacheDefaultProjectID string
}

func (r *mqlScaleway) iamApiKeys() ([]any, error) {
	orgID := conn(r.MqlRuntime).OrganizationID()
	resp, err := iamAPI(r.MqlRuntime).ListAPIKeys(&iam.ListAPIKeysRequest{
		OrganizationID: &orgID,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permIAMReadOnly)
	}
	now := time.Now()
	out := make([]any, 0, len(resp.APIKeys))
	for _, k := range resp.APIKeys {
		if k == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.iam.apiKey", apiKeyArgs(k, now))
		if err != nil {
			return nil, err
		}
		key := res.(*mqlScalewayIamApiKey)
		key.cacheUserID = strPtr(k.UserID)
		key.cacheApplicationID = strPtr(k.ApplicationID)
		key.cacheDefaultProjectID = k.DefaultProjectID
		out = append(out, res)
	}
	return out, nil
}

// apiKeyArgs maps an API key's metadata. The secret key is never read: the
// list API does not return it, and it is not mapped even if it were.
func apiKeyArgs(k *iam.APIKey, now time.Time) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData("scaleway.iam.apiKey/" + k.AccessKey),
		"accessKey":   llx.StringData(k.AccessKey),
		"description": llx.StringData(k.Description),
		"createdAt":   llx.TimeDataPtr(k.CreatedAt),
		"updatedAt":   llx.TimeDataPtr(k.UpdatedAt),
		"expiresAt":   llx.TimeDataPtr(k.ExpiresAt),
		"expired":     llx.BoolData(apiKeyExpired(k.ExpiresAt, now)),
		"creationIp":  llx.StringData(k.CreationIP),
		"editable":    llx.BoolData(k.Editable),
		"deletable":   llx.BoolData(k.Deletable),
		"managed":     llx.BoolData(k.Managed),
	}
}

// apiKeyExpired reports whether a key with the given expiration has expired
// at now. A key without an expiration never expires.
func apiKeyExpired(expiresAt *time.Time, now time.Time) bool {
	return expiresAt != nil && !expiresAt.After(now)
}

func (r *mqlScalewayIamApiKey) id() (string, error) {
	return "scaleway.iam.apiKey/" + r.AccessKey.Data, nil
}

func (r *mqlScalewayIamApiKey) defaultProject() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.DefaultProject, r.cacheDefaultProjectID)
}

func (r *mqlScalewayIamApiKey) user() (*mqlScalewayIamUser, error) {
	u, ok, err := userByID(r.MqlRuntime, r.cacheUserID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return u, nil
}

func (r *mqlScalewayIamApiKey) application() (*mqlScalewayIamApplication, error) {
	a, ok, err := applicationByID(r.MqlRuntime, r.cacheApplicationID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Application.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return a, nil
}

func userByID(runtime *plugin.Runtime, id string) (*mqlScalewayIamUser, bool, error) {
	if id == "" {
		return nil, false, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, false, err
	}
	users := rt.GetIamUsers()
	if users.Error != nil {
		return nil, false, users.Error
	}
	return lookupByID(runtime, users.Data, id, func(u *mqlScalewayIamUser) string { return u.Id.Data })
}

func applicationByID(runtime *plugin.Runtime, id string) (*mqlScalewayIamApplication, bool, error) {
	if id == "" {
		return nil, false, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, false, err
	}
	apps := rt.GetIamApplications()
	if apps.Error != nil {
		return nil, false, apps.Error
	}
	return lookupByID(runtime, apps.Data, id, func(a *mqlScalewayIamApplication) string { return a.Id.Data })
}

func groupByID(runtime *plugin.Runtime, id string) (*mqlScalewayIamGroup, bool, error) {
	if id == "" {
		return nil, false, nil
	}
	rt, err := root(runtime)
	if err != nil {
		return nil, false, err
	}
	groups := rt.GetIamGroups()
	if groups.Error != nil {
		return nil, false, groups.Error
	}
	return lookupByID(runtime, groups.Data, id, func(g *mqlScalewayIamGroup) string { return g.Id.Data })
}

// ---- SSH keys ----

type mqlScalewayIamSshKeyInternal struct {
	cacheProjectID string
}

func (r *mqlScaleway) iamSshKeys() ([]any, error) {
	orgID := conn(r.MqlRuntime).OrganizationID()
	resp, err := iamAPI(r.MqlRuntime).ListSSHKeys(&iam.ListSSHKeysRequest{
		OrganizationID: &orgID,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permIAMReadOnly)
	}
	out := make([]any, 0, len(resp.SSHKeys))
	for _, k := range resp.SSHKeys {
		if k == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.iam.sshKey", sshKeyArgs(k))
		if err != nil {
			return nil, err
		}
		res.(*mqlScalewayIamSshKey).cacheProjectID = k.ProjectID
		out = append(out, res)
	}
	return out, nil
}

// sshKeyArgs maps an SSH key. The algorithm and size are read from the public
// key itself; both stay empty for a key that cannot be parsed.
func sshKeyArgs(k *iam.SSHKey) map[string]*llx.RawData {
	publicKey := strings.TrimSpace(k.PublicKey)
	algorithm, bits := sshutil.ParsePublicKey(publicKey)
	return map[string]*llx.RawData{
		"__id":        llx.StringData("scaleway.iam.sshKey/" + k.ID),
		"id":          llx.StringData(k.ID),
		"name":        llx.StringData(k.Name),
		"publicKey":   llx.StringData(publicKey),
		"fingerprint": llx.StringData(k.Fingerprint),
		"algorithm":   llx.StringData(algorithm),
		"bits":        llx.IntData(bits),
		"disabled":    llx.BoolData(k.Disabled),
		"createdAt":   llx.TimeDataPtr(k.CreatedAt),
		"updatedAt":   llx.TimeDataPtr(k.UpdatedAt),
	}
}

func (r *mqlScalewayIamSshKey) organization() (*mqlScalewayOrganization, error) {
	return organizationResource(r.MqlRuntime)
}

func (r *mqlScalewayIamSshKey) project() (*mqlScalewayProject, error) {
	return setProject(r.MqlRuntime, &r.Project, r.cacheProjectID)
}

// ---- applications ----

func (r *mqlScaleway) iamApplications() ([]any, error) {
	resp, err := iamAPI(r.MqlRuntime).ListApplications(&iam.ListApplicationsRequest{
		OrganizationID: conn(r.MqlRuntime).OrganizationID(),
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permIAMReadOnly)
	}
	out := make([]any, 0, len(resp.Applications))
	for _, a := range resp.Applications {
		if a == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.iam.application", map[string]*llx.RawData{
			"__id":        llx.StringData("scaleway.iam.application/" + a.ID),
			"id":          llx.StringData(a.ID),
			"name":        llx.StringData(a.Name),
			"description": llx.StringData(a.Description),
			"tags":        llx.ArrayData(tagsToAny(a.Tags), types.String),
			"editable":    llx.BoolData(a.Editable),
			"deletable":   llx.BoolData(a.Deletable),
			"managed":     llx.BoolData(a.Managed),
			"createdAt":   llx.TimeDataPtr(a.CreatedAt),
			"updatedAt":   llx.TimeDataPtr(a.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlScalewayIamApplication) organization() (*mqlScalewayOrganization, error) {
	return organizationResource(r.MqlRuntime)
}

func (r *mqlScalewayIamApplication) apiKeys() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	keys := rt.GetIamApiKeys()
	if keys.Error != nil {
		return nil, keys.Error
	}
	return filterList(keys.Data, func(k *mqlScalewayIamApiKey) bool { return k.cacheApplicationID == r.Id.Data }), nil
}

func (r *mqlScalewayIamApplication) groups() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	groups := rt.GetIamGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	return filterList(groups.Data, func(g *mqlScalewayIamGroup) bool {
		return slices.Contains(g.cacheApplicationIDs, r.Id.Data)
	}), nil
}

func (r *mqlScalewayIamApplication) policies() ([]any, error) {
	return policiesWhere(r.MqlRuntime, func(p *mqlScalewayIamPolicy) bool { return p.cacheApplicationID == r.Id.Data })
}

func (r *mqlScalewayIamApplication) effectivePolicies() ([]any, error) {
	groups := r.GetGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	memberOf := groupIDs(groups.Data)
	return policiesWhere(r.MqlRuntime, func(p *mqlScalewayIamPolicy) bool {
		return policyApplies(p.cacheApplicationID, p.cacheGroupID, r.Id.Data, memberOf)
	})
}

// ---- groups ----

type mqlScalewayIamGroupInternal struct {
	cacheUserIDs        []string
	cacheApplicationIDs []string
}

func (r *mqlScaleway) iamGroups() ([]any, error) {
	resp, err := iamAPI(r.MqlRuntime).ListGroups(&iam.ListGroupsRequest{
		OrganizationID: conn(r.MqlRuntime).OrganizationID(),
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permIAMReadOnly)
	}
	out := make([]any, 0, len(resp.Groups))
	for _, g := range resp.Groups {
		if g == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.iam.group", map[string]*llx.RawData{
			"__id":        llx.StringData("scaleway.iam.group/" + g.ID),
			"id":          llx.StringData(g.ID),
			"name":        llx.StringData(g.Name),
			"description": llx.StringData(g.Description),
			"tags":        llx.ArrayData(tagsToAny(g.Tags), types.String),
			"editable":    llx.BoolData(g.Editable),
			"deletable":   llx.BoolData(g.Deletable),
			"managed":     llx.BoolData(g.Managed),
			"createdAt":   llx.TimeDataPtr(g.CreatedAt),
			"updatedAt":   llx.TimeDataPtr(g.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		grp := res.(*mqlScalewayIamGroup)
		grp.cacheUserIDs = g.UserIDs
		grp.cacheApplicationIDs = g.ApplicationIDs
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlScalewayIamGroup) organization() (*mqlScalewayOrganization, error) {
	return organizationResource(r.MqlRuntime)
}

func (r *mqlScalewayIamGroup) users() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	users := rt.GetIamUsers()
	if users.Error != nil {
		return nil, users.Error
	}
	return pickIndexed(r.MqlRuntime, users.Data, r.cacheUserIDs, func(u *mqlScalewayIamUser) string { return u.Id.Data })
}

func (r *mqlScalewayIamGroup) applications() ([]any, error) {
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	apps := rt.GetIamApplications()
	if apps.Error != nil {
		return nil, apps.Error
	}
	return pickIndexed(r.MqlRuntime, apps.Data, r.cacheApplicationIDs, func(a *mqlScalewayIamApplication) string { return a.Id.Data })
}

func (r *mqlScalewayIamGroup) policies() ([]any, error) {
	return policiesWhere(r.MqlRuntime, func(p *mqlScalewayIamPolicy) bool { return p.cacheGroupID == r.Id.Data })
}

// ---- policies ----

type mqlScalewayIamPolicyInternal struct {
	cacheUserID        string
	cacheGroupID       string
	cacheApplicationID string
}

func (r *mqlScaleway) iamPolicies() ([]any, error) {
	resp, err := iamAPI(r.MqlRuntime).ListPolicies(&iam.ListPoliciesRequest{
		OrganizationID: conn(r.MqlRuntime).OrganizationID(),
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permIAMReadOnly)
	}
	out := make([]any, 0, len(resp.Policies))
	for _, p := range resp.Policies {
		if p == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.iam.policy", map[string]*llx.RawData{
			"__id":        llx.StringData("scaleway.iam.policy/" + p.ID),
			"id":          llx.StringData(p.ID),
			"name":        llx.StringData(p.Name),
			"description": llx.StringData(p.Description),
			"tags":        llx.ArrayData(tagsToAny(p.Tags), types.String),
			"editable":    llx.BoolData(p.Editable),
			"deletable":   llx.BoolData(p.Deletable),
			"managed":     llx.BoolData(p.Managed),
			"noPrincipal": llx.BoolData(p.NoPrincipal != nil && *p.NoPrincipal),
			"createdAt":   llx.TimeDataPtr(p.CreatedAt),
			"updatedAt":   llx.TimeDataPtr(p.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		pol := res.(*mqlScalewayIamPolicy)
		pol.cacheUserID = strPtr(p.UserID)
		pol.cacheGroupID = strPtr(p.GroupID)
		pol.cacheApplicationID = strPtr(p.ApplicationID)
		out = append(out, res)
	}
	return out, nil
}

func policiesWhere(runtime *plugin.Runtime, keep func(*mqlScalewayIamPolicy) bool) ([]any, error) {
	rt, err := root(runtime)
	if err != nil {
		return nil, err
	}
	policies := rt.GetIamPolicies()
	if policies.Error != nil {
		return nil, policies.Error
	}
	return filterList(policies.Data, keep), nil
}

// groupIDs returns the IDs of a list of group resources.
func groupIDs(groups []any) []string {
	ids := make([]string, 0, len(groups))
	for _, g := range groups {
		if grp, ok := g.(*mqlScalewayIamGroup); ok && grp.Id.Data != "" {
			ids = append(ids, grp.Id.Data)
		}
	}
	return ids
}

// policyApplies reports whether a policy applies to a principal: it is
// attached to the principal itself (policyPrincipalID is the policy's user or
// application ID, whichever kind the principal is), or to a group the
// principal is a member of. An empty ID never matches, so a policy attached
// to another kind of principal is not picked up by a principal without an ID.
func policyApplies(policyPrincipalID, policyGroupID, principalID string, memberOf []string) bool {
	if principalID != "" && policyPrincipalID == principalID {
		return true
	}
	return policyGroupID != "" && slices.Contains(memberOf, policyGroupID)
}

func (r *mqlScalewayIamPolicy) organization() (*mqlScalewayOrganization, error) {
	return organizationResource(r.MqlRuntime)
}

func (r *mqlScalewayIamPolicy) user() (*mqlScalewayIamUser, error) {
	u, ok, err := userByID(r.MqlRuntime, r.cacheUserID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return u, nil
}

func (r *mqlScalewayIamPolicy) group() (*mqlScalewayIamGroup, error) {
	g, ok, err := groupByID(r.MqlRuntime, r.cacheGroupID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Group.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return g, nil
}

func (r *mqlScalewayIamPolicy) application() (*mqlScalewayIamApplication, error) {
	a, ok, err := applicationByID(r.MqlRuntime, r.cacheApplicationID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Application.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return a, nil
}

// ---- rules ----

type mqlScalewayIamRuleInternal struct {
	cacheOrganizationID string
	cacheProjectIDs     []string
}

func (r *mqlScalewayIamPolicy) rules() ([]any, error) {
	resp, err := iamAPI(r.MqlRuntime).ListRules(&iam.ListRulesRequest{
		PolicyID: r.Id.Data,
	}, scw.WithAllPages())
	if err != nil {
		return nil, classifyError(err, permIAMReadOnly)
	}
	out := make([]any, 0, len(resp.Rules))
	for _, rule := range resp.Rules {
		if rule == nil {
			continue
		}
		var permissionSets []string
		if rule.PermissionSetNames != nil {
			permissionSets = *rule.PermissionSetNames
		}
		res, err := CreateResource(r.MqlRuntime, "scaleway.iam.rule", map[string]*llx.RawData{
			"__id":                    llx.StringData("scaleway.iam.rule/" + rule.ID),
			"id":                      llx.StringData(rule.ID),
			"permissionSetNames":      llx.ArrayData(strsToAny(permissionSets), types.String),
			"permissionSetsScopeType": llx.StringData(enumString(rule.PermissionSetsScopeType)),
			"condition":               llx.StringData(rule.Condition),
			"effect":                  llx.StringData(ruleEffect(rule.Deny)),
			"organizationWide":        llx.BoolDataPtr(ruleOrganizationWide(rule)),
		})
		if err != nil {
			return nil, err
		}
		mr := res.(*mqlScalewayIamRule)
		mr.cacheOrganizationID = strPtr(rule.OrganizationID)
		if rule.ProjectIDs != nil {
			mr.cacheProjectIDs = *rule.ProjectIDs
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlScalewayIamRule) organization() (*mqlScalewayOrganization, error) {
	if r.cacheOrganizationID == "" {
		r.Organization.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return organizationResource(r.MqlRuntime)
}

func (r *mqlScalewayIamRule) projects() ([]any, error) {
	if len(r.cacheProjectIDs) == 0 {
		return []any{}, nil
	}
	rt, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	projects := rt.GetProjects()
	if projects.Error != nil {
		return nil, projects.Error
	}
	return pickIndexed(r.MqlRuntime, projects.Data, r.cacheProjectIDs, func(p *mqlScalewayProject) string { return p.Id.Data })
}

// enumString returns the string of an SDK enum, or "" for the SDK's
// placeholder, which means the API sent no value. The SDK spells it unknown_*,
// *_unknown or unknown, depending on the product.
func enumString[T ~string](v T) string {
	s := string(v)
	if s == "unknown" || strings.HasPrefix(s, "unknown_") || strings.HasSuffix(s, "_unknown") {
		return ""
	}
	return s
}

// ruleOrganizationWide reports whether a rule is scoped to the whole
// organization. A rule has exactly one scope: the organization, a list of
// projects, or the account root user. It is nil when the API returned none of
// them, since the scope is then unknown.
func ruleOrganizationWide(rule *iam.Rule) *bool {
	wide := false
	switch {
	case strPtr(rule.OrganizationID) != "":
		wide = true
	case rule.ProjectIDs != nil, strPtr(rule.AccountRootUserID) != "":
	default:
		return nil
	}
	return &wide
}

// ruleEffect names what a policy rule does with its permission sets.
func ruleEffect(deny bool) string {
	if deny {
		return "deny"
	}
	return "allow"
}
