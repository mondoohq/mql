// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// trustStatement is one statement of a role's trust policy, with every value
// that the policy syntax allows as a string or a list brought to a list.
type trustStatement struct {
	effect    string // allow or deny
	actions   []string
	qcs       []string
	service   []string
	federated []string
	condition map[string]any
}

func (s trustStatement) allows() bool { return s.effect == "allow" }

// policyKey reads a key of a policy object. The CAM syntax writes its keys in
// lower case; another case is accepted, so that a statement is never skipped
// for its spelling.
func policyKey(m map[string]any, key string) (any, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

// malformedTrustPolicy is the error for a policy document, a role's trust
// policy or a bucket policy, that does not have the structure of a policy.
func malformedTrustPolicy(format string, a ...any) error {
	return llx.MalformedData(fmt.Errorf("cannot read the policy document: "+format, a...))
}

// policyStrings reads a value that is one string or a list of strings.
func policyStrings(v any, what string) ([]string, error) {
	switch x := v.(type) {
	case string:
		return []string{x}, nil
	case []any:
		res := make([]string, 0, len(x))
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				return nil, malformedTrustPolicy("%s holds a value that is not a string", what)
			}
			res = append(res, s)
		}
		return res, nil
	}
	return nil, malformedTrustPolicy("%s is neither a string nor a list of strings", what)
}

// parseTrustStatements reads the statements of a decoded trust policy. It is
// strict: anything it cannot place (no statement, an effect other than allow
// or deny, a statement without a principal, an unknown principal type) is an
// error, because every field derived from the statements would otherwise
// report fewer principals than the policy trusts.
func parseTrustStatements(doc any) ([]trustStatement, error) {
	root, ok := doc.(map[string]any)
	if !ok {
		return nil, malformedTrustPolicy("the document is not an object")
	}
	raw, ok := policyKey(root, "statement")
	if !ok || raw == nil {
		return nil, malformedTrustPolicy("the document has no statement")
	}
	var items []any
	switch x := raw.(type) {
	case []any:
		items = x
	case map[string]any:
		items = []any{x}
	default:
		return nil, malformedTrustPolicy("statement is neither an object nor a list")
	}

	res := make([]trustStatement, 0, len(items))
	for i, item := range items {
		st, ok := item.(map[string]any)
		if !ok {
			return nil, malformedTrustPolicy("statement %d is not an object", i)
		}
		parsed, err := parseTrustStatement(st, i)
		if err != nil {
			return nil, err
		}
		res = append(res, parsed)
	}
	return res, nil
}

func parseTrustStatement(st map[string]any, i int) (trustStatement, error) {
	res := trustStatement{actions: []string{}, qcs: []string{}, service: []string{}, federated: []string{}}

	effect, _ := policyKey(st, "effect")
	res.effect = strings.ToLower(anyString(effect))
	if res.effect != "allow" && res.effect != "deny" {
		return res, malformedTrustPolicy("statement %d has the effect %q", i, anyString(effect))
	}

	if action, ok := policyKey(st, "action"); ok && action != nil {
		actions, err := policyStrings(action, fmt.Sprintf("the action of statement %d", i))
		if err != nil {
			return res, err
		}
		res.actions = actions
	}

	if cond, ok := policyKey(st, "condition"); ok && cond != nil {
		m, ok := cond.(map[string]any)
		if !ok {
			return res, malformedTrustPolicy("the condition of statement %d is not an object", i)
		}
		if len(m) > 0 {
			res.condition = m
		}
	}

	principal, ok := policyKey(st, "principal")
	if !ok || principal == nil {
		return res, malformedTrustPolicy("statement %d has no principal", i)
	}
	switch p := principal.(type) {
	case string:
		// A bare principal, in practice "*".
		res.qcs = []string{p}
	case map[string]any:
		for kind, v := range p {
			vals, err := policyStrings(v, fmt.Sprintf("the %s principal of statement %d", kind, i))
			if err != nil {
				return res, err
			}
			switch strings.ToLower(kind) {
			case "qcs":
				res.qcs = append(res.qcs, vals...)
			case "service":
				res.service = append(res.service, vals...)
			case "federated":
				res.federated = append(res.federated, vals...)
			default:
				return res, malformedTrustPolicy("statement %d has a principal of the unknown type %q", i, kind)
			}
		}
	default:
		return res, malformedTrustPolicy("the principal of statement %d is neither a string nor an object", i)
	}
	return res, nil
}

// trustedBy collects one kind of principal from every allow statement, each
// value once, in the order of the policy.
func trustedBy(stmts []trustStatement, pick func(trustStatement) []string) []string {
	res := []string{}
	for _, s := range stmts {
		if !s.allows() {
			continue
		}
		for _, p := range pick(s) {
			if !slices.Contains(res, p) {
				res = append(res, p)
			}
		}
	}
	return res
}

func qcsPrincipals(s trustStatement) []string       { return s.qcs }
func servicePrincipals(s trustStatement) []string   { return s.service }
func federatedPrincipals(s trustStatement) []string { return s.federated }

// trustsAnyone reports whether an allow statement names the principal that
// stands for every caller. Conditions are not evaluated.
func trustsAnyone(stmts []trustStatement) bool {
	for _, pick := range []func(trustStatement) []string{qcsPrincipals, servicePrincipals, federatedPrincipals} {
		for _, p := range trustedBy(stmts, pick) {
			if slices.Contains(cosAnyonePrincipals, p) {
				return true
			}
		}
	}
	return false
}

// camAccountOf matches the account (main account UIN) in a CAM resource name
// such as qcs::cam::uin/100000000001:root.
var camAccountOf = regexp.MustCompile(`^qcs::cam::uin/([0-9]+):`)

func camAccountUin(name string) string {
	if m := camAccountOf.FindStringSubmatch(name); m != nil {
		return m[1]
	}
	return ""
}

// externalPrincipals returns the trusted qcs principals that are not proven
// to belong to the given account: another account's, the anyone principal,
// and every name the account cannot be read from.
func externalPrincipals(stmts []trustStatement, ownUin string) []string {
	res := []string{}
	for _, p := range trustedBy(stmts, qcsPrincipals) {
		if uin := camAccountUin(p); uin == "" || uin != ownUin {
			res = append(res, p)
		}
	}
	return res
}

func trustStatementDicts(stmts []trustStatement) []any {
	res := make([]any, 0, len(stmts))
	for _, s := range stmts {
		var condition any
		if s.condition != nil {
			condition = s.condition
		}
		res = append(res, map[string]any{
			"effect":              s.effect,
			"actions":             stringsToAny(s.actions),
			"qcsPrincipals":       stringsToAny(s.qcs),
			"servicePrincipals":   stringsToAny(s.service),
			"federatedPrincipals": stringsToAny(s.federated),
			"condition":           condition,
		})
	}
	return res
}

func stringsToAny(items []string) []any {
	res := make([]any, 0, len(items))
	for _, s := range items {
		res = append(res, s)
	}
	return res
}

// trustPolicy reads the statements of the role's trust policy. The second
// value is false for a role without a trust policy, which every derived field
// reports as null. A document that failed to decode fails the derived fields
// with the same error.
func (r *mqlTencentcloudCamRole) trustPolicy() ([]trustStatement, bool, error) {
	doc := r.GetDocument()
	if doc.Error != nil {
		return nil, false, doc.Error
	}
	if doc.IsNull() || doc.Data == nil {
		return nil, false, nil
	}
	stmts, err := parseTrustStatements(doc.Data)
	if err != nil {
		return nil, false, err
	}
	return stmts, true, nil
}

// trustList answers a list field derived from the trust policy.
func (r *mqlTencentcloudCamRole) trustList(field *plugin.TValue[[]any], derive func([]trustStatement) ([]any, error)) ([]any, error) {
	stmts, ok, err := r.trustPolicy()
	if err != nil {
		return nil, err
	}
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return derive(stmts)
}

func (r *mqlTencentcloudCamRole) trustStatements() ([]any, error) {
	return r.trustList(&r.TrustStatements, func(stmts []trustStatement) ([]any, error) {
		return trustStatementDicts(stmts), nil
	})
}

func (r *mqlTencentcloudCamRole) trustedPrincipals() ([]any, error) {
	return r.trustList(&r.TrustedPrincipals, func(stmts []trustStatement) ([]any, error) {
		return stringsToAny(trustedBy(stmts, qcsPrincipals)), nil
	})
}

func (r *mqlTencentcloudCamRole) trustedServices() ([]any, error) {
	return r.trustList(&r.TrustedServices, func(stmts []trustStatement) ([]any, error) {
		return stringsToAny(trustedBy(stmts, servicePrincipals)), nil
	})
}

func (r *mqlTencentcloudCamRole) trustedFederatedPrincipals() ([]any, error) {
	return r.trustList(&r.TrustedFederatedPrincipals, func(stmts []trustStatement) ([]any, error) {
		return stringsToAny(trustedBy(stmts, federatedPrincipals)), nil
	})
}

func (r *mqlTencentcloudCamRole) trustedExternalPrincipals() ([]any, error) {
	return r.trustList(&r.TrustedExternalPrincipals, func(stmts []trustStatement) ([]any, error) {
		own := camAccountUin(r.Arn.Data)
		if own == "" {
			// Without the role's own account every principal would read as
			// external, or none would.
			return nil, llx.MalformedData(fmt.Errorf("cannot read the account of the role from its arn %q", r.Arn.Data))
		}
		return stringsToAny(externalPrincipals(stmts, own)), nil
	})
}

func (r *mqlTencentcloudCamRole) trustsAnyPrincipal() (bool, error) {
	stmts, ok, err := r.trustPolicy()
	if err != nil {
		return false, err
	}
	if !ok {
		r.TrustsAnyPrincipal.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return trustsAnyone(stmts), nil
}
