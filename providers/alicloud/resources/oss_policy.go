// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/netx"
)

// The two condition keys that limit where a request may come from, each with
// the one operator it is counted under. Both pairs are the ones the condition
// field of alicloud.ram.policy.statement documents. Every other key, such as
// acs:SecureTransport, says nothing about who is calling, and a key whose
// meaning is not established here is left out on purpose: an uncounted key
// only keeps a statement reported, a wrongly counted one hides it.
const (
	ossConditionSourceIP  = "acs:SourceIp"
	ossConditionSourceVpc = "acs:SourceVpc"
)

// conditionValues reads the values of one condition key, which the policy
// grammar writes as a single string or as a list of strings. Values of any
// other JSON type are dropped.
func conditionValues(raw any) []string {
	switch v := raw.(type) {
	case string:
		return []string{v}
	case []any:
		res := make([]string, 0, len(v))
		for _, entry := range v {
			if s, ok := entry.(string); ok {
				res = append(res, s)
			}
		}
		return res
	}
	return nil
}

// ossConditionLimitsSource reports whether a statement's condition block
// limits where requests may come from. The operators of a block all have to
// hold, so one limiting entry is enough.
//
// IpAddress on acs:SourceIp counts when every value is an address or a CIDR
// block and together they do not cover every address. StringEquals on
// acs:SourceVpc counts when it names at least one VPC. Operator and key are
// compared exactly as written here.
func ossConditionLimitsSource(condition map[string]any) bool {
	for operator, block := range condition {
		keys, ok := block.(map[string]any)
		if !ok {
			continue
		}
		for key, raw := range keys {
			values := conditionValues(raw)
			switch {
			case operator == "IpAddress" && key == ossConditionSourceIP:
				if len(values) == 0 {
					continue
				}
				set, unparsed := netx.ParseAddressSet(values, netx.ParseOptions{})
				if len(unparsed) == 0 && !set.ContainsAllAddresses() {
					return true
				}
			case operator == "StringEquals" && key == ossConditionSourceVpc:
				for _, v := range values {
					if strings.TrimSpace(v) != "" {
						return true
					}
				}
			}
		}
	}
	return false
}

// ossPolicyHasWildcardGrant reports whether an allowing statement names "*" as
// a principal without a condition that limits where requests come from.
// Denying statements are not weighed against the grant.
func ossPolicyHasWildcardGrant(statements []policyStatement) bool {
	for _, s := range statements {
		if !policyGrantsAnonymousAccess([]policyStatement{s}) {
			continue
		}
		if !ossConditionLimitsSource(s.Condition) {
			return true
		}
	}
	return false
}

// isDigits reports whether s is a non-empty run of ASCII digits, the form an
// account ID or a RAM user ID takes.
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// ossPrincipalNamedAccount reads the account out of a principal written as a
// resource name, <acs|arn>:<service>:<region>:<account>:<relative-id>. It is
// empty for any other form and for a wildcarded account field.
func ossPrincipalNamedAccount(principal string) string {
	fields := strings.SplitN(principal, ":", 5)
	if len(fields) < 5 || (fields[0] != "acs" && fields[0] != "arn") {
		return ""
	}
	account := strings.TrimSpace(fields[3])
	if account == "*" {
		return ""
	}
	return account
}

// ossExternalPrincipals lists the principals of the allowing statements that
// do not belong to the owner account, as the policy writes them, sorted and
// deduplicated.
//
// A bare numeric principal is ambiguous: it is the ID of an account or of a
// RAM user. One that differs from the owner is therefore looked up among the
// account's own RAM users through accountUserIDs, which is only called once
// such a principal turns up. The wildcard is left to hasWildcardPolicy. An
// entry of any other form cannot be shown to belong to the owner and is listed.
func ossExternalPrincipals(statements []policyStatement, owner string, accountUserIDs func() (map[string]struct{}, error)) ([]string, error) {
	var users map[string]struct{}
	external := map[string]struct{}{}
	for _, s := range statements {
		if !s.isAllow() {
			continue
		}
		for _, entries := range s.Principal {
			for _, p := range entries {
				p = strings.TrimSpace(p)
				if p == "" || p == "*" || p == owner {
					continue
				}
				if account := ossPrincipalNamedAccount(p); account != "" {
					if account != owner {
						external[p] = struct{}{}
					}
					continue
				}
				if isDigits(p) {
					if users == nil {
						var err error
						if users, err = accountUserIDs(); err != nil {
							return nil, err
						}
						if users == nil {
							users = map[string]struct{}{}
						}
					}
					if _, own := users[p]; own {
						continue
					}
				}
				external[p] = struct{}{}
			}
		}
	}
	return sortedKeys(external), nil
}

// ramUserIDs returns the IDs of the scanned account's RAM users, read through
// the alicloud.ram resource so the list is fetched once per scan.
func ramUserIDs(runtime *plugin.Runtime) (map[string]struct{}, error) {
	ram, err := CreateResource(runtime, "alicloud.ram", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	users := ram.(*mqlAlicloudRam).GetUsers()
	if users.Error != nil {
		return nil, users.Error
	}
	res := make(map[string]struct{}, len(users.Data))
	for _, entry := range users.Data {
		user, ok := entry.(*mqlAlicloudRamUser)
		if !ok || user.UserId.Data == "" {
			continue
		}
		res[user.UserId.Data] = struct{}{}
	}
	return res, nil
}

// readPolicyStatements decodes the bucket policy.
func (a *mqlAlicloudOssBucket) readPolicyStatements() (statements []policyStatement, attached, read bool, err error) {
	return ossReadPolicyStatements(a.GetPolicy())
}

// ossReadPolicyStatements decodes the policy document of a bucket or of an
// access point. attached is false when there is no policy, read is false when
// the policy could not be read. Both are answers a derived field must not turn
// into a verdict on the policy.
func ossReadPolicyStatements(policy *plugin.TValue[string]) (statements []policyStatement, attached, read bool, err error) {
	if policy.Error != nil {
		return nil, false, false, policy.Error
	}
	if policy.IsNull() {
		return nil, false, false, nil
	}
	if strings.TrimSpace(policy.Data) == "" {
		return nil, false, true, nil
	}
	statements, err = parsePolicyDocument(policy.Data)
	if err != nil {
		return nil, false, false, err
	}
	return statements, true, true, nil
}

func (a *mqlAlicloudOssBucket) policyStatements() ([]any, error) {
	statements, _, read, err := a.readPolicyStatements()
	if err != nil {
		return nil, err
	}
	if !read {
		a.PolicyStatements.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newPolicyStatements(a.MqlRuntime, "oss/"+a.Name.Data, statements)
}

func (a *mqlAlicloudOssBucket) hasWildcardPolicy() (bool, error) {
	statements, attached, _, err := a.readPolicyStatements()
	if err != nil {
		return false, err
	}
	if !attached {
		a.HasWildcardPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return ossPolicyHasWildcardGrant(statements), nil
}

func (a *mqlAlicloudOssBucket) externalPrincipals() ([]any, error) {
	statements, attached, _, err := a.readPolicyStatements()
	if err != nil {
		return nil, err
	}
	if !attached {
		a.ExternalPrincipals.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	owner := a.GetOwnerId()
	if owner.Error != nil {
		return nil, owner.Error
	}
	if owner.IsNull() || strings.TrimSpace(owner.Data) == "" {
		// without the owner every principal would count as external
		a.ExternalPrincipals.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	external, err := ossExternalPrincipals(statements, strings.TrimSpace(owner.Data), func() (map[string]struct{}, error) {
		return ramUserIDs(a.MqlRuntime)
	})
	if err != nil {
		return nil, err
	}
	return strsToAny(external), nil
}
