// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const (
	trustActionAssumeRole            = "sts:assumerole"
	trustActionAssumeRoleWebIdentity = "sts:assumerolewithwebidentity"
	oidcProviderArnResourcePrefix    = "oidc-provider/"
)

// roleTrustAnalysis is what a role trust policy says about cross-account and
// OIDC federation trust. Every list is sorted and holds each value once.
type roleTrustAnalysis struct {
	// accounts other than the role's own that an Allow statement lets call
	// sts:AssumeRole with neither an sts:ExternalId nor an MFA condition
	unconditionedExternalAccounts []string
	// an Allow statement lets the wildcard principal call sts:AssumeRole with
	// neither an sts:ExternalId nor an MFA condition
	unconditionedWildcardPrincipal bool
	// ARNs of the IAM OIDC providers an Allow statement lets call
	// sts:AssumeRoleWithWebIdentity
	oidcProviderArns []string
	// the subset of oidcProviderArns named by a statement that has no
	// condition limiting the provider's subject claim
	oidcProviderArnsWithoutSubject []string
}

func (r *roleTrustAnalysis) hasUnconditionedCrossAccountTrust() bool {
	return r.unconditionedWildcardPrincipal || len(r.unconditionedExternalAccounts) > 0
}

// analyzeRoleTrustPolicy reads a role trust policy, plain or URL-encoded JSON,
// for the role of account ownAccount. Each statement is judged alone: IAM
// grants when one Allow statement matches, so a condition on one statement
// does not narrow another.
func analyzeRoleTrustPolicy(policyJSON string, ownAccount string) (*roleTrustAnalysis, error) {
	policy, err := parsePolicyStatements(policyJSON)
	if err != nil {
		return nil, err
	}

	accounts := map[string]struct{}{}
	providers := map[string]struct{}{}
	unscopedProviders := map[string]struct{}{}
	res := &roleTrustAnalysis{}

	for i := range policy.Statements {
		stmt := policy.Statements[i]
		if !strings.EqualFold(stmt.Effect, "Allow") {
			continue
		}
		var conditions map[string]any
		if len(stmt.Condition) > 0 {
			if err := json.Unmarshal(stmt.Condition, &conditions); err != nil {
				return nil, err
			}
		}

		if statementCoversAction(stmt.Action.Value(), stmt.NotAction.Value(), trustActionAssumeRole) &&
			!conditionRequiresStringKey(conditions, "sts:ExternalId") && !conditionRequiresMfa(conditions) {
			for typ, values := range stmt.Principal.Data() {
				if !strings.EqualFold(typ, "AWS") {
					continue
				}
				for _, p := range values {
					if p == "*" {
						res.unconditionedWildcardPrincipal = true
						continue
					}
					if acct := accountIdFromPrincipal(p); acct != "" && acct != ownAccount {
						accounts[acct] = struct{}{}
					}
				}
			}
		}

		if statementCoversAction(stmt.Action.Value(), stmt.NotAction.Value(), trustActionAssumeRoleWebIdentity) {
			for typ, values := range stmt.Principal.Data() {
				if !strings.EqualFold(typ, "Federated") {
					continue
				}
				for _, p := range values {
					issuer, ok := oidcIssuerFromProviderArn(p)
					if !ok {
						continue
					}
					providers[p] = struct{}{}
					if !conditionRequiresStringKey(conditions, issuer+":sub") {
						unscopedProviders[p] = struct{}{}
					}
				}
			}
		}
	}

	res.unconditionedExternalAccounts = sortedKeys(accounts)
	res.oidcProviderArns = sortedKeys(providers)
	res.oidcProviderArnsWithoutSubject = sortedKeys(unscopedProviders)
	return res, nil
}

// statementCoversAction reports whether a statement's Action or NotAction
// element covers action, which is given in lower case. Action names are
// case-insensitive and may hold the * and ? wildcards. A statement with
// NotAction covers every action none of its patterns matches.
func statementCoversAction(actions, notActions []string, action string) bool {
	matches := func(patterns []string) bool {
		return slices.ContainsFunc(patterns, func(pattern string) bool {
			return policyWildcardMatch(strings.ToLower(pattern), action)
		})
	}
	if len(actions) > 0 {
		return matches(actions)
	}
	return len(notActions) > 0 && !matches(notActions)
}

// oidcIssuerFromProviderArn returns the issuer of an IAM OIDC provider, which
// is the provider URL without the scheme, from the provider's ARN, for example
// token.actions.githubusercontent.com from
// arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com.
// The issuer is the prefix of the provider's condition keys. It is false for a
// SAML provider and for the built-in web identity providers, which a trust
// policy names by host (cognito-identity.amazonaws.com) and not by ARN.
func oidcIssuerFromProviderArn(principal string) (string, bool) {
	parsed, err := arn.Parse(principal)
	if err != nil || parsed.Service != "iam" {
		return "", false
	}
	issuer, ok := strings.CutPrefix(parsed.Resource, oidcProviderArnResourcePrefix)
	if !ok || issuer == "" {
		return "", false
	}
	return issuer, true
}

// conditionRequiresStringKey reports whether a statement's conditions let only
// requests through whose value for key is one of a limited set: a
// StringEquals, StringEqualsIgnoreCase or StringLike condition on key whose
// values do not match everything. Condition keys are case-insensitive. An
// IfExists operator or the ForAllValues qualifier is true for a request
// without the key, so it counts only beside a Null condition that demands the
// key.
func conditionRequiresStringKey(conditions map[string]any, key string) bool {
	for op, opVal := range conditions {
		keys, ok := opVal.(map[string]any)
		if !ok {
			continue
		}
		base, passesWithoutKey := conditionOperator(op)
		switch base {
		case "stringequals", "stringequalsignorecase", "stringlike":
		default:
			continue
		}
		for k, val := range keys {
			if !strings.EqualFold(k, key) || conditionValueMatchesAll(val, base) {
				continue
			}
			if passesWithoutKey && !conditionRequiresKey(conditions, k) {
				continue
			}
			return true
		}
	}
	return false
}

// conditionRequiresMfa reports whether a statement's conditions let only
// requests signed with MFA through: Bool on aws:MultiFactorAuthPresent with
// the value true, or a numeric upper limit on aws:MultiFactorAuthAge. Both
// keys are absent from a request made without MFA, so an IfExists operator
// lets such a request through and counts only beside a Null condition that
// demands the key.
func conditionRequiresMfa(conditions map[string]any) bool {
	for op, opVal := range conditions {
		keys, ok := opVal.(map[string]any)
		if !ok {
			continue
		}
		base, passesWithoutKey := conditionOperator(op)
		for k, val := range keys {
			var required bool
			switch {
			case base == "bool" && strings.EqualFold(k, "aws:MultiFactorAuthPresent"):
				required = isTrueConditionValue(val)
			case (base == "numericlessthan" || base == "numericlessthanequals" || base == "numericequals") &&
				strings.EqualFold(k, "aws:MultiFactorAuthAge"):
				required = true
			}
			if !required {
				continue
			}
			if passesWithoutKey && !conditionRequiresKey(conditions, k) {
				continue
			}
			return true
		}
	}
	return false
}

// isTrueConditionValue reports whether every value of a Bool condition is
// true. The value may be a JSON bool, a string or a list of either. A list is
// matched when one of its values matches, so a list that also holds false
// does not require true.
func isTrueConditionValue(v any) bool {
	switch val := v.(type) {
	case bool:
		return val
	case string:
		return strings.EqualFold(val, "true")
	case []any:
		if len(val) == 0 {
			return false
		}
		for _, item := range val {
			if _, nested := item.([]any); nested || !isTrueConditionValue(item) {
				return false
			}
		}
		return true
	}
	return false
}

// trustAnalysis analyzes the role's trust policy. The result is nil, without
// an error, when the role has no readable trust policy: the callers then mark
// their field null, since "nothing was read" must not be published as "no
// such trust".
func (a *mqlAwsIamRole) trustAnalysis() (*roleTrustAnalysis, error) {
	doc := a.GetAssumeRolePolicyDocument()
	if doc.Error != nil {
		return nil, doc.Error
	}
	// A document that IAM did not return, or that did not parse, is stored as
	// a nil map.
	if m, ok := doc.Data.(map[string]any); !ok || len(m) == 0 {
		return nil, nil
	}
	raw, err := json.Marshal(doc.Data)
	if err != nil {
		return nil, err
	}
	parsed, err := arn.Parse(a.Arn.Data)
	if err != nil {
		return nil, fmt.Errorf("cannot read the owning account from arn %q: %w", a.Arn.Data, err)
	}
	// Without the owner every account in the policy would count as external.
	if !isAwsAccountId(parsed.AccountID) {
		return nil, fmt.Errorf("arn %q names no owning account", a.Arn.Data)
	}
	return analyzeRoleTrustPolicy(string(raw), parsed.AccountID)
}

func (a *mqlAwsIamRole) hasCrossAccountTrustWithoutExternalIdOrMfa() (bool, error) {
	trust, err := a.trustAnalysis()
	if err != nil {
		return false, err
	}
	if trust == nil {
		a.HasCrossAccountTrustWithoutExternalIdOrMfa.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return trust.hasUnconditionedCrossAccountTrust(), nil
}

func (a *mqlAwsIamRole) externalAccountsWithoutExternalIdOrMfa() ([]any, error) {
	trust, err := a.trustAnalysis()
	if err != nil {
		return nil, err
	}
	if trust == nil {
		a.ExternalAccountsWithoutExternalIdOrMfa.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := make([]any, 0, len(trust.unconditionedExternalAccounts))
	for _, acct := range trust.unconditionedExternalAccounts {
		res = append(res, acct)
	}
	return res, nil
}

func (a *mqlAwsIamRole) hasOidcTrustWithoutSubjectCondition() (bool, error) {
	trust, err := a.trustAnalysis()
	if err != nil {
		return false, err
	}
	if trust == nil {
		a.HasOidcTrustWithoutSubjectCondition.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return len(trust.oidcProviderArnsWithoutSubject) > 0, nil
}

// trustedOidcProviders resolves the OIDC providers the trust policy names
// through the account's provider list, which is fetched once and cached, and
// only when the policy names a provider.
func (a *mqlAwsIamRole) trustedOidcProviders() ([]any, error) {
	trust, err := a.trustAnalysis()
	if err != nil {
		return nil, err
	}
	if trust == nil {
		a.TrustedOidcProviders.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := []any{}
	if len(trust.oidcProviderArns) == 0 {
		return res, nil
	}
	providers, err := accountOidcProviders(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	for _, p := range providers {
		if slices.Contains(trust.oidcProviderArns, p.Arn.Data) {
			res = append(res, p)
		}
	}
	return res, nil
}

// accountOidcProviders returns the IAM OIDC providers of the account through
// aws.iam.oidcProviders, so the list call runs once and is cached. A refused
// list call is returned as its error.
func accountOidcProviders(runtime *plugin.Runtime) ([]*mqlAwsIamOidcProvider, error) {
	iam, err := CreateResource(runtime, ResourceAwsIam, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	providers := iam.(*mqlAwsIam).GetOidcProviders()
	if providers.Error != nil {
		return nil, providers.Error
	}
	res := make([]*mqlAwsIamOidcProvider, 0, len(providers.Data))
	for _, raw := range providers.Data {
		if p, ok := raw.(*mqlAwsIamOidcProvider); ok {
			res = append(res, p)
		}
	}
	return res, nil
}

// normalizeOidcIssuer brings an OIDC issuer, with or without its scheme, to
// the form two issuers are compared in: no scheme, no trailing slash, and the
// host in lower case. The path keeps its case. The result is empty when
// nothing is left.
func normalizeOidcIssuer(issuer string) string {
	issuer = strings.TrimSpace(issuer)
	if i := strings.Index(issuer, "://"); i >= 0 {
		issuer = issuer[i+len("://"):]
	}
	issuer = strings.TrimRight(issuer, "/")
	host, path, hasPath := strings.Cut(issuer, "/")
	host = strings.ToLower(host)
	if !hasPath {
		return host
	}
	return host + "/" + path
}

// oidcProviderForIssuer returns the provider among providers whose issuer, read
// from its ARN, is issuerURL. It is nil when issuerURL is empty or no provider
// has that issuer.
func oidcProviderForIssuer(issuerURL string, providers []*mqlAwsIamOidcProvider) *mqlAwsIamOidcProvider {
	want := normalizeOidcIssuer(issuerURL)
	if want == "" {
		return nil
	}
	for _, p := range providers {
		if p == nil {
			continue
		}
		issuer, ok := oidcIssuerFromProviderArn(p.Arn.Data)
		if ok && normalizeOidcIssuer(issuer) == want {
			return p
		}
	}
	return nil
}
