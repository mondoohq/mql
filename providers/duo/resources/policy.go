// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/duo/connection"
)

func (r *mqlDuo) policies() ([]any, error) {
	policies, err := cachedPolicies(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(policies))
	for _, p := range policies {
		res, err := newMqlDuoPolicy(r.MqlRuntime, p)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// globalPolicy takes the global policy from the policy list, so that it is
// the same resource as its entry in policies, and asks for it by its
// shortcut key only when the list does not hold it.
func (r *mqlDuo) globalPolicy() (*mqlDuoPolicy, error) {
	policies, err := cachedPolicies(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	for _, p := range policies {
		if v := p.IsGlobalPolicy.Ptr(); v != nil && *v {
			return newMqlDuoPolicy(r.MqlRuntime, p)
		}
	}

	var p apiPolicy
	if err := getObject(duoConn(r.MqlRuntime), endpointGlobalPolicy, connection.PermReadResource, &p); err != nil {
		return nil, err
	}
	if p.PolicyKey == "" {
		// The shortcut key, when the answer does not repeat the real one.
		p.PolicyKey = "global"
	}
	return newMqlDuoPolicy(r.MqlRuntime, p)
}

func newMqlDuoPolicy(runtime *plugin.Runtime, p apiPolicy) (*mqlDuoPolicy, error) {
	res, err := CreateResource(runtime, "duo.policy", policyArgs(p))
	if err != nil {
		return nil, err
	}
	return res.(*mqlDuoPolicy), nil
}

func policyArgs(p apiPolicy) map[string]*llx.RawData {
	sections := map[string]any{}
	for k, v := range p.Sections {
		sections[k] = v
	}
	var newUser, userAuth *string
	if v, ok := sectionString(p.Sections, "new_user", "new_user_behavior"); ok {
		newUser = &v
	}
	if v, ok := sectionString(p.Sections, "authentication_policy", "user_auth_behavior"); ok {
		userAuth = &v
	}
	return map[string]*llx.RawData{
		"__id":               llx.StringData(p.PolicyKey),
		"key":                llx.StringData(p.PolicyKey),
		"name":               llx.StringData(p.PolicyName),
		"isGlobalPolicy":     llx.BoolData(p.IsGlobalPolicy.Ptr() != nil && *p.IsGlobalPolicy.Ptr()),
		"createdAt":          llx.TimeDataPtr(p.CreatedAt.Ptr()),
		"updatedAt":          llx.TimeDataPtr(p.UpdatedAt.Ptr()),
		"sections":           llx.DictData(sections),
		"newUserBehavior":    llx.StringDataPtr(newUser),
		"userAuthBehavior":   llx.StringDataPtr(userAuth),
		"allowedAuthMethods": sectionListData(p.Sections, "authentication_methods", "allowed_auth_list"),
		"blockedAuthMethods": sectionListData(p.Sections, "authentication_methods", "blocked_auth_list"),
	}
}

// sectionString reads a string setting of a policy section. ok is false when
// the policy does not set the section or the key, which means it inherits
// the value from the global policy.
func sectionString(sections map[string]any, section, key string) (string, bool) {
	s, ok := sections[section].(map[string]any)
	if !ok {
		return "", false
	}
	v, ok := s[key].(string)
	return v, ok
}

// sectionList reads a list setting of a policy section, written as a
// comma-separated string or as an array. ok is false when the policy does
// not set it.
func sectionList(sections map[string]any, section, key string) ([]string, bool) {
	s, ok := sections[section].(map[string]any)
	if !ok {
		return nil, false
	}
	switch v := s[key].(type) {
	case string:
		return splitComma(v), true
	case []any:
		out := []string{}
		for _, item := range v {
			if str, ok := item.(string); ok && str != "" {
				out = append(out, str)
			}
		}
		return out, true
	default:
		return nil, false
	}
}

func sectionListData(sections map[string]any, section, key string) *llx.RawData {
	list, ok := sectionList(sections, section, key)
	if !ok {
		return llx.NilData
	}
	return strSliceData(list)
}

func (r *mqlDuoPolicy) id() (string, error) {
	return r.Key.Data, nil
}

func (r *mqlDuoPolicy) integrations() ([]any, error) {
	integrations, err := cachedIntegrations(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	// The global policy applies to every integration without a custom
	// application policy; a custom policy to those that name it.
	global := r.IsGlobalPolicy.Data
	out := []any{}
	for _, in := range integrations {
		if !policyAppliesTo(global, r.Key.Data, in.PolicyKey) {
			continue
		}
		res, err := newMqlDuoIntegration(r.MqlRuntime, in)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// policyAppliesTo reports whether a policy is the application policy of an
// integration with the given policy key.
func policyAppliesTo(global bool, policyKey, integrationPolicyKey string) bool {
	if global {
		return integrationPolicyKey == ""
	}
	return integrationPolicyKey != "" && integrationPolicyKey == policyKey
}
