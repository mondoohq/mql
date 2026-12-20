// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"slices"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/akeyless/connection"
	"go.mondoo.com/mql/types"
)

// pathRuleTypes are the rule types that grant capabilities on a path of
// objects. They are reported by akeyless.role.rules (the rule types of
// akeyless-go v5 SetRoleRule).
var pathRuleTypes = map[string]bool{
	"item-rule":        true,
	"target-rule":      true,
	"role-rule":        true,
	"auth-method-rule": true,
	"sra-rule":         true,
	"ara-rule":         true,
}

// accessRuleFields maps the rule types that grant access to account-wide
// views (audit logs, analytics, reports, events) to the role field that
// reports them. These rules carry no capabilities of interest: their path
// says whether the role sees everything (/*), only its own (/self), or a
// scope.
var accessRuleFields = map[string]string{
	"search-rule":          "auditAccess",
	"reports-rule":         "analyticsAccess",
	"gw-reports-rule":      "gwAnalyticsAccess",
	"sra-reports-rule":     "sraReportsAccess",
	"ara-reports-rule":     "araReportsAccess",
	"usage-reports-rule":   "usageReportsAccess",
	"event-rule":           "eventCenterAccess",
	"event-forwarder-rule": "eventForwardersAccess",
	"reverse-rbac-rule":    "reverseRbacAccess",
}

// Access levels, from the narrowest to the widest.
const (
	accessNone   = "none"
	accessOwn    = "own"
	accessScoped = "scoped"
	accessAll    = "all"
)

var accessRank = map[string]int{accessNone: 0, accessOwn: 1, accessScoped: 2, accessAll: 3}

// accessLevel converts the path of an access rule into none, own, scoped, or
// all. A rule whose path is neither everything nor the role's own grants
// access to a part of the account, which is reported as scoped rather than
// as none, so that an unknown path never reads as no access.
func accessLevel(path string) string {
	switch path {
	case "":
		return accessNone
	case "/*":
		return accessAll
	case "/self":
		return accessOwn
	default:
		return accessScoped
	}
}

// splitRoleRules separates the path rules of a role from its access rules
// and from rules of any other type. The access levels map holds one entry
// per access field, "none" when the role has no rule for it; when a role has
// several rules of one access type, the widest level wins. The other rules
// map a rule type to the paths its rules name.
func splitRoleRules(rules []connection.PathRule) ([]connection.PathRule, map[string]string, map[string][]string) {
	levels := map[string]string{}
	for _, field := range accessRuleFields {
		levels[field] = accessNone
	}
	pathRules := []connection.PathRule{}
	other := map[string][]string{}
	for _, r := range rules {
		if field, ok := accessRuleFields[r.Type]; ok {
			if level := accessLevel(r.Path); accessRank[level] > accessRank[levels[field]] {
				levels[field] = level
			}
			continue
		}
		if pathRuleTypes[r.Type] {
			pathRules = append(pathRules, r)
			continue
		}
		other[r.Type] = append(other[r.Type], r.Path)
	}
	return pathRules, levels, other
}

func (r *mqlAkeyless) roles() ([]any, error) {
	list, err := akeylessConn(r.MqlRuntime).Roles(context.Background())
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(list))
	for i := range list {
		m, err := newRole(r.MqlRuntime, &list[i])
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

type mqlAkeylessRoleInternal struct {
	cachePathRules  []connection.PathRule
	cacheAuthAssocs []connection.RoleAuthMethodAssociation
}

func newRole(runtime *plugin.Runtime, role *connection.Role) (*mqlAkeylessRole, error) {
	var rules []connection.PathRule
	var admin *bool
	if role.Rules != nil {
		rules = role.Rules.PathRules
		admin = role.Rules.Admin
	}
	pathRules, levels, otherRules := splitRoleRules(rules)
	other := make(map[string]any, len(otherRules))
	for ruleType, paths := range otherRules {
		other[ruleType] = strSlice(paths)
	}

	args := map[string]*llx.RawData{
		"__id":             llx.StringData("akeyless.role/" + role.Name),
		"id":               llx.IntDataPtr(role.ID),
		"name":             llx.StringData(role.Name),
		"description":      llx.StringData(role.Comment),
		"deleteProtection": llx.BoolDataPtr(role.DeleteProtection),
		"admin":            llx.BoolDataPtr(admin),
		"otherRules":       llx.DictData(other),
		"createdAt":        llx.TimeDataPtr(nonZeroTime(role.CreationDate)),
		"updatedAt":        llx.TimeDataPtr(nonZeroTime(role.ModificationDate)),
		"lastAccessedAt":   llx.TimeDataPtr(nonZeroTime(role.AccessDate)),
	}
	for field, level := range levels {
		args[field] = llx.StringData(level)
	}
	res, err := CreateResource(runtime, "akeyless.role", args)
	if err != nil {
		return nil, err
	}
	m := res.(*mqlAkeylessRole)
	m.cachePathRules = pathRules
	m.cacheAuthAssocs = role.AuthMethodAssocs
	return m, nil
}

func (r *mqlAkeylessRole) rules() ([]any, error) {
	res := make([]any, 0, len(r.cachePathRules))
	for i, rule := range r.cachePathRules {
		m, err := CreateResource(r.MqlRuntime, "akeyless.role.rule", map[string]*llx.RawData{
			"__id":         llx.StringData("akeyless.role.rule/" + r.Name.Data + "/" + strconv.Itoa(i) + "/" + rule.Type + "/" + rule.Path),
			"type":         llx.StringData(rule.Type),
			"path":         llx.StringData(rule.Path),
			"capabilities": llx.ArrayData(strSlice(rule.Capabilities), types.String),
			"isDeny":       llx.BoolData(slices.Contains(rule.Capabilities, "deny")),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

func (r *mqlAkeylessRole) authMethodAssociations() ([]any, error) {
	res := make([]any, 0, len(r.cacheAuthAssocs))
	for _, a := range r.cacheAuthAssocs {
		m, err := newRoleAssociation(r.MqlRuntime, roleAssociation{
			id:            a.AssocID,
			roleName:      r.Name.Data,
			accessID:      a.AuthMethodAccessID,
			subClaims:     a.AuthMethodSubClaims,
			caseSensitive: a.SubClaimsCaseSensitive,
		})
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

// findRole returns the role with the given name, or nil when the account
// lists none.
func findRole(runtime *plugin.Runtime, name string) (*mqlAkeylessRole, error) {
	if name == "" {
		return nil, nil
	}
	role, err := akeylessConn(runtime).RoleByName(context.Background(), name)
	if err != nil {
		return nil, connection.Classify(err)
	}
	if role == nil {
		return nil, nil
	}
	return newRole(runtime, role)
}

// roleAssociation is one role to auth method association, as either side
// of it reports it.
type roleAssociation struct {
	id            string
	roleName      string
	accessID      string
	subClaims     map[string][]string
	caseSensitive *bool
}

type mqlAkeylessRoleAssociationInternal struct {
	cacheRoleName string
	cacheAccessID string
}

func subClaimsDict(claims map[string][]string) map[string]any {
	d := make(map[string]any, len(claims))
	for k, v := range claims {
		d[k] = strSlice(v)
	}
	return d
}

func newRoleAssociation(runtime *plugin.Runtime, a roleAssociation) (*mqlAkeylessRoleAssociation, error) {
	id := a.id
	if id == "" {
		id = a.roleName + "\x00" + a.accessID
	}
	res, err := CreateResource(runtime, "akeyless.roleAssociation", map[string]*llx.RawData{
		"__id":                   llx.StringData("akeyless.roleAssociation/" + id),
		"id":                     llx.StringData(a.id),
		"subClaims":              llx.DictData(subClaimsDict(a.subClaims)),
		"subClaimsCaseSensitive": llx.BoolDataPtr(a.caseSensitive),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlAkeylessRoleAssociation)
	m.cacheRoleName = a.roleName
	m.cacheAccessID = a.accessID
	return m, nil
}

func (r *mqlAkeylessRoleAssociation) role() (*mqlAkeylessRole, error) {
	role, err := findRole(r.MqlRuntime, r.cacheRoleName)
	if err != nil {
		return nil, err
	}
	if role == nil {
		nullResource(&r.Role)
	}
	return role, nil
}

func (r *mqlAkeylessRoleAssociation) authMethod() (*mqlAkeylessAuthMethod, error) {
	am, err := findAuthMethod(r.MqlRuntime, r.cacheAccessID)
	if err != nil {
		return nil, err
	}
	if am == nil {
		nullResource(&r.AuthMethod)
	}
	return am, nil
}

// authMethods resolves the auth methods of the role's associations through
// the cached auth method list. An auth method named twice is listed once;
// one the account does not list is left out.
func (r *mqlAkeylessRole) authMethods() ([]any, error) {
	res := []any{}
	seen := map[string]bool{}
	for _, a := range r.cacheAuthAssocs {
		if a.AuthMethodAccessID == "" || seen[a.AuthMethodAccessID] {
			continue
		}
		seen[a.AuthMethodAccessID] = true
		am, err := findAuthMethod(r.MqlRuntime, a.AuthMethodAccessID)
		if err != nil {
			return nil, err
		}
		if am != nil {
			res = append(res, am)
		}
	}
	return res, nil
}
