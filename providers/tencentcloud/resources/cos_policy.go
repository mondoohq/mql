// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
)

// bucketStatement is one statement of a COS bucket policy: what a trust
// statement holds, plus the resources the statement covers.
type bucketStatement struct {
	trustStatement
	resources []string
}

// parseBucketStatements reads the statements of a decoded bucket policy with
// the parser of the CAM trust policies, which is strict about what it cannot
// place. A policy without statements grants nothing and reads as no
// statements, not as an error.
func parseBucketStatements(doc map[string]any) ([]bucketStatement, error) {
	raw, ok := policyKey(doc, "statement")
	if !ok || raw == nil {
		return []bucketStatement{}, nil
	}
	parsed, err := parseTrustStatements(doc)
	if err != nil {
		return nil, err
	}
	// parseTrustStatements accepted the shape, so raw is one statement or a
	// list of statements, each an object.
	items, isList := raw.([]any)
	if !isList {
		items = []any{raw}
	}
	res := make([]bucketStatement, 0, len(parsed))
	for i, s := range parsed {
		st := bucketStatement{trustStatement: s, resources: []string{}}
		item, _ := items[i].(map[string]any)
		if resource, ok := policyKey(item, "resource"); ok && resource != nil {
			st.resources, err = policyStrings(resource, fmt.Sprintf("the resource of statement %d", i))
			if err != nil {
				return nil, err
			}
		}
		res = append(res, st)
	}
	return res, nil
}

func (s bucketStatement) namesAnyone() bool {
	for _, principals := range [][]string{s.qcs, s.service, s.federated} {
		for _, p := range principals {
			if slices.Contains(cosAnyonePrincipals, p) {
				return true
			}
		}
	}
	return false
}

// conditionLimitsCallerAddress reports whether a statement's condition limits
// the callers to listed addresses: the ip_equal operator on the qcs:ip key,
// where every value is an address or a range that is not the whole address
// space. Any other operator or key is not judged. A value that cannot be read
// as an address leaves the condition unjudged too, so the statement keeps
// counting as open to every caller.
func conditionLimitsCallerAddress(condition map[string]any) bool {
	for operator, operands := range condition {
		if !strings.EqualFold(operator, "ip_equal") {
			continue
		}
		keys, ok := operands.(map[string]any)
		if !ok {
			continue
		}
		for key, v := range keys {
			if !strings.EqualFold(key, "qcs:ip") {
				continue
			}
			values, err := policyStrings(v, "qcs:ip")
			if err == nil && len(values) > 0 && !slices.ContainsFunc(values, coversEveryAddress) {
				return true
			}
		}
	}
	return false
}

// coversEveryAddress reports whether a qcs:ip value fails to narrow the
// caller: a range with a prefix length of zero, or a value that is neither an
// address nor a range.
func coversEveryAddress(value string) bool {
	value = strings.TrimSpace(value)
	if prefix, err := netip.ParsePrefix(value); err == nil {
		return prefix.Bits() == 0
	}
	_, err := netip.ParseAddr(value)
	return err != nil
}

// grantsEveryCaller reports whether an allow statement names the principal
// that stands for every caller without limiting the caller's address.
func grantsEveryCaller(stmts []bucketStatement) bool {
	for _, s := range stmts {
		if s.allows() && s.namesAnyone() && !conditionLimitsCallerAddress(s.condition) {
			return true
		}
	}
	return false
}

// externalAccountUins returns the accounts, other than owner, that the qcs
// principals of the allow statements name, each once and sorted. The second
// value is false when the owner is unknown: every account would then read as
// external.
func externalAccountUins(stmts []bucketStatement, owner string) ([]string, bool) {
	if owner == "" {
		return nil, false
	}
	res := []string{}
	for _, s := range stmts {
		if !s.allows() {
			continue
		}
		for _, p := range s.qcs {
			if uin := camAccountUin(p); uin != "" && uin != owner && !slices.Contains(res, uin) {
				res = append(res, uin)
			}
		}
	}
	slices.Sort(res)
	return res, true
}

func bucketStatementDicts(stmts []bucketStatement) []any {
	res := make([]any, 0, len(stmts))
	for _, s := range stmts {
		var condition any
		if s.condition != nil {
			condition = s.condition
		}
		res = append(res, map[string]any{
			"effect":              s.effect,
			"actions":             stringsToAny(s.actions),
			"resources":           stringsToAny(s.resources),
			"qcsPrincipals":       stringsToAny(s.qcs),
			"servicePrincipals":   stringsToAny(s.service),
			"federatedPrincipals": stringsToAny(s.federated),
			"condition":           condition,
		})
	}
	return res
}

// parsedPolicy reads the statements of the bucket policy. The second value
// is false for a bucket without a policy, which every derived field reports
// as null. A refused read is an error.
func (r *mqlTencentcloudCosBucket) parsedPolicy() ([]bucketStatement, bool, error) {
	doc, err := r.fetchPolicy()
	if err != nil {
		return nil, false, err
	}
	if doc == nil {
		return nil, false, nil
	}
	stmts, err := parseBucketStatements(doc)
	if err != nil {
		return nil, false, err
	}
	return stmts, true, nil
}

func (r *mqlTencentcloudCosBucket) policyStatements() ([]any, error) {
	stmts, ok, err := r.parsedPolicy()
	if err != nil {
		return nil, err
	}
	if !ok {
		r.PolicyStatements.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return bucketStatementDicts(stmts), nil
}

func (r *mqlTencentcloudCosBucket) hasWildcardPolicy() (bool, error) {
	stmts, ok, err := r.parsedPolicy()
	if err != nil {
		return false, err
	}
	if !ok {
		r.HasWildcardPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return grantsEveryCaller(stmts), nil
}

func (r *mqlTencentcloudCosBucket) externalAccountPrincipals() ([]any, error) {
	stmts, ok, err := r.parsedPolicy()
	if err != nil {
		return nil, err
	}
	if !ok {
		r.ExternalAccountPrincipals.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	// The bucket listing returns the buckets of the account the credential
	// belongs to, so that account is the owner.
	id, err := r.MqlRuntime.Connection.(*connection.TencentcloudConnection).Identify()
	if err != nil {
		return nil, classifyError(err, "cam:GetUserAppId")
	}
	uins, ok := externalAccountUins(stmts, id.OwnerUin)
	if !ok {
		r.ExternalAccountPrincipals.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return stringsToAny(uins), nil
}
