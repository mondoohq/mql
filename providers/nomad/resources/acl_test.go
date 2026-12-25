// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/hashicorp/nomad/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func policyNames(list []any) []string {
	names := []string{}
	for _, p := range list {
		names = append(names, p.(*mqlNomadAclPolicy).Name.Data)
	}
	return names
}

// Synthetic: from acl-policies.json and acl-policy-*.json.
func TestAclPolicies(t *testing.T) {
	f := newFakeNomad(t)
	root := testRoot(t, f)

	list := root.GetAclPolicies()
	require.NoError(t, list.Error)
	require.Equal(t, []string{"anonymous", "ops", "web-vars"}, policyNames(list.Data))

	anon := list.Data[0].(*mqlNomadAclPolicy)
	assert.Equal(t, "Allow read-only access for anonymous requests", anon.Description.Data)
	assert.Contains(t, anon.GetRules().Data, `policy = "write"`)
	// The anonymous policy of the fixture grants write on default, which is
	// what the anonymous check must catch.
	assert.Equal(t, []any{"namespace:default"}, anon.GetWriteScopes().Data)
	assert.Equal(t, int64(12), anon.ModifyIndex.Data)
	job := anon.GetJob()
	require.NoError(t, job.Error)
	assert.Nil(t, job.Data, "a policy not tied to a job has no job")

	ops := list.Data[1].(*mqlNomadAclPolicy)
	assert.Equal(t, []any{"namespace:*", "operator"}, ops.GetWriteScopes().Data)
	assert.Equal(t, 1, f.hitCount("/v1/acl/policy/ops"), "rules and writeScopes share one read")

	webVars := list.Data[2].(*mqlNomadAclPolicy)
	assert.Equal(t, []any{}, webVars.GetWriteScopes().Data)
	assert.Equal(t, "frontend", webVars.JobGroup.Data)
	assert.Equal(t, "", webVars.JobTask.Data)
	wj := webVars.GetJob()
	require.NoError(t, wj.Error)
	require.NotNil(t, wj.Data)
	assert.Equal(t, "web", wj.Data.Id.Data)
	assert.Equal(t, "prod", wj.Data.namespaceName)
}

// Synthetic: rules that do not parse are malformed data, never an empty list
// that would read as a read-only policy.
func TestAclPolicyMalformedRules(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/acl/policy/anonymous", 200, `{"Name":"anonymous","Rules":"namespace \"default\" { policy = "}`)
	root := testRoot(t, f)
	anon := root.GetAclPolicies().Data[0].(*mqlNomadAclPolicy)
	scopes := anon.GetWriteScopes()
	require.Error(t, scopes.Error)
	assert.True(t, errors.Is(scopes.Error, llx.ErrMalformedData))
}

// Synthetic: a token without the capability to list policies gets a
// forbidden error, not an empty list.
func TestAclPoliciesForbidden(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/acl/policies", 403, "Permission denied")
	list := testRoot(t, f).GetAclPolicies()
	require.Error(t, list.Error)
	assert.True(t, errors.Is(list.Error, llx.ErrForbidden))

	f2 := newFakeNomad(t)
	f2.respond("/v1/acl/policies", 400, "ACL support disabled")
	list = testRoot(t, f2).GetAclPolicies()
	assert.True(t, errors.Is(list.Error, llx.ErrNotApplicable))
}

func TestAclRoles(t *testing.T) {
	f := newFakeNomad(t)
	roles := testRoot(t, f).GetAclRoles()
	require.NoError(t, roles.Error)
	require.Len(t, roles.Data, 1)
	role := roles.Data[0].(*mqlNomadAclRole)
	assert.Equal(t, "e7a8d2c0-3b6c-4b26-8d9a-0f2b7c8e9a11", role.Id.Data)
	assert.Equal(t, "operators", role.Name.Data)
	pols := role.GetPolicies()
	require.NoError(t, pols.Error)
	assert.Equal(t, []string{"ops"}, policyNames(pols.Data), "a policy name that matches no policy is skipped")
}

// Synthetic: from acl-tokens-page1.json and acl-tokens-page2.json, two pages.
func TestAclTokens(t *testing.T) {
	f := newFakeNomad(t)
	tokens := testRoot(t, f).GetAclTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 2, "both pages are read")
	assert.Equal(t, 2, f.hitCount("/v1/acl/tokens"))

	mgmt := tokens.Data[0].(*mqlNomadAclToken)
	assert.Equal(t, "1b5c9f7e-0000-4000-8000-000000000001", mgmt.AccessorId.Data)
	assert.Equal(t, "management", mgmt.Type.Data)
	assert.True(t, mgmt.Global.Data)
	assert.True(t, mgmt.ExpiresAt.IsNull(), "a token that never expires has a null expiration time")
	assert.Equal(t, time.Date(2026, 11, 2, 10, 15, 30, 123456789, time.UTC), *mgmt.CreatedAt.Data)
	assert.Equal(t, []any{}, mgmt.GetPolicies().Data)
	assert.Equal(t, []any{}, mgmt.GetRoles().Data)

	ci := tokens.Data[1].(*mqlNomadAclToken)
	assert.Equal(t, "client", ci.Type.Data)
	assert.False(t, ci.Global.Data)
	require.NotNil(t, ci.ExpiresAt.Data)
	assert.Equal(t, time.Date(2027, 1, 1, 8, 0, 0, 0, time.UTC), *ci.ExpiresAt.Data)
	assert.Equal(t, []string{"ops"}, policyNames(ci.GetPolicies().Data))
	roles := ci.GetRoles()
	require.NoError(t, roles.Error)
	require.Len(t, roles.Data, 1)
	assert.Equal(t, "operators", roles.Data[0].(*mqlNomadAclRole).Name.Data)

	// The list carries secret IDs in the fixture; no field returns them.
	for _, tok := range tokens.Data {
		assert.NotContains(t, fmt.Sprintf("%+v", tok), "PLACEHOLDER-SECRET")
	}
	assert.Zero(t, f.hitCount("/v1/acl/token/1b5c9f7e-0000-4000-8000-000000000001"), "the token detail, which carries the secret, is never read")
}

// Synthetic: from acl-auth-method-okta.json.
func TestAclAuthMethod(t *testing.T) {
	f := newFakeNomad(t)
	methods := testRoot(t, f).GetAclAuthMethods()
	require.NoError(t, methods.Error)
	require.Len(t, methods.Data, 1)
	m := methods.Data[0].(*mqlNomadAclAuthMethod)

	assert.Equal(t, "OIDC", m.Type.Data)
	assert.True(t, m.IsDefault.Data)
	assert.Equal(t, "global", m.GetTokenLocality().Data)
	assert.Equal(t, "${auth_method_type}-${value.user}", m.GetTokenNameFormat().Data)
	assert.Equal(t, int64(3600), m.GetMaxTokenTtlSeconds().Data)
	assert.Equal(t, "https://example.okta.com/oauth2/default", m.GetOidcDiscoveryUrl().Data)
	assert.Equal(t, "0oa1b2c3d4", m.GetOidcClientId().Data)
	assert.True(t, m.GetOidcClientSecretSet().Data)
	assert.True(t, m.GetOidcPkceEnabled().Data)
	assert.Equal(t, []any{"groups"}, m.GetOidcScopes().Data)
	assert.Equal(t, []any{"0oa1b2c3d4"}, m.GetBoundAudiences().Data)
	assert.Equal(t, []any{"https://example.okta.com/oauth2/default"}, m.GetBoundIssuers().Data)
	assert.Equal(t, []any{"https://nomad.example.com:4646/ui/settings/tokens"}, m.GetAllowedRedirectUris().Data)
	assert.Equal(t, []any{"RS256"}, m.GetSigningAlgs().Data)
	assert.Equal(t, map[string]any{"email": "user"}, m.GetClaimMappings().Data)
	assert.Equal(t, map[string]any{"groups": "groups"}, m.GetListClaimMappings().Data)
	assert.Equal(t, "", m.GetJwksUrl().Data)
	assert.Equal(t, time.Date(2026, 10, 2, 12, 0, 0, 0, time.UTC), *m.GetUpdatedAt().Data)
	assert.Equal(t, 1, f.hitCount("/v1/acl/auth-method/okta"))
	assert.NotContains(t, fmt.Sprintf("%+v", m), "PLACEHOLDER-CLIENT-SECRET")

	rules := m.GetBindingRules()
	require.NoError(t, rules.Error)
	require.Len(t, rules.Data, 1)
	assert.Equal(t, "698fdad6-dcb3-79dd-dc72-b43374057dea", rules.Data[0].(*mqlNomadAclBindingRule).Id.Data)
}

// Measured: Nomad 2.1.1, 2026-12-21. The list and the detail of a cluster with
// a JWT and an OIDC auth method, shortened to the fields read here. Without an
// id of its own the second method reports the values of the first.
func TestAclAuthMethodsKeepTheirOwnValues(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/acl/auth-methods", 200, `[{"CreateIndex":23,"Default":true,"ModifyIndex":23,"Name":"jwt","Type":"JWT"},
		{"CreateIndex":24,"Default":false,"ModifyIndex":24,"Name":"oidc","Type":"OIDC"}]`)
	f.respond("/v1/acl/auth-method/jwt", 200, `{"MaxTokenTTL":"10m0s","Name":"jwt","Type":"JWT","TokenLocality":"local","Default":true,"Config":{"SigningAlgs":["ES256"]}}`)
	f.respond("/v1/acl/auth-method/oidc", 200, `{"MaxTokenTTL":"1h0m0s","Name":"oidc","Type":"OIDC","TokenLocality":"global","Default":false,"Config":{"OIDCClientSecret":"redacted","SigningAlgs":["RS256"]}}`)

	methods := testRoot(t, f).GetAclAuthMethods()
	require.NoError(t, methods.Error)
	require.Len(t, methods.Data, 2)

	jwt := methods.Data[0].(*mqlNomadAclAuthMethod)
	assert.Equal(t, "jwt", jwt.Name.Data)
	assert.Equal(t, "local", jwt.GetTokenLocality().Data)
	assert.False(t, jwt.GetOidcClientSecretSet().Data)

	oidc := methods.Data[1].(*mqlNomadAclAuthMethod)
	assert.Equal(t, "oidc", oidc.Name.Data)
	assert.Equal(t, "OIDC", oidc.Type.Data)
	assert.False(t, oidc.IsDefault.Data)
	assert.Equal(t, "global", oidc.GetTokenLocality().Data)
	assert.Equal(t, int64(3600), oidc.GetMaxTokenTtlSeconds().Data)
	assert.True(t, oidc.GetOidcClientSecretSet().Data)
}

// Synthetic: an auth method without a client secret reports false.
func TestAclAuthMethodNoSecret(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/acl/auth-method/okta", 200, `{"Name":"okta","Type":"JWT","Config":{"JWKSURL":"https://example.com/.well-known/jwks.json"}}`)
	m := testRoot(t, f).GetAclAuthMethods().Data[0].(*mqlNomadAclAuthMethod)
	assert.False(t, m.GetOidcClientSecretSet().Data)
	assert.Equal(t, "https://example.com/.well-known/jwks.json", m.GetJwksUrl().Data)
	assert.Nil(t, m.GetCreatedAt().Data, "an absent time is null, not year 1")
}

func TestAclBindingRule(t *testing.T) {
	f := newFakeNomad(t)
	rules := testRoot(t, f).GetAclBindingRules()
	require.NoError(t, rules.Error)
	require.Len(t, rules.Data, 1)
	b := rules.Data[0].(*mqlNomadAclBindingRule)
	assert.Equal(t, "Engineering", b.Description.Data)
	assert.Equal(t, "engineering in list.groups", b.GetSelector().Data)
	assert.Equal(t, "role", b.GetBindType().Data)
	assert.Equal(t, "operators", b.GetBindName().Data)
	method := b.GetAuthMethod()
	require.NoError(t, method.Error)
	require.NotNil(t, method.Data)
	assert.Equal(t, "okta", method.Data.Name.Data)
}

// Synthetic: from acl-policies.json, acl-roles.json and acl-tokens-page*.json.
func TestInitNomadAclResources(t *testing.T) {
	f := newFakeNomad(t)
	root := testRoot(t, f)
	rt := root.MqlRuntime

	_, policy, err := initNomadAclPolicy(rt, map[string]*llx.RawData{"name": llx.StringData("anonymous")})
	require.NoError(t, err)
	assert.Equal(t, "anonymous", policy.(*mqlNomadAclPolicy).Name.Data)
	_, _, err = initNomadAclPolicy(rt, map[string]*llx.RawData{"name": llx.StringData("nope")})
	assert.ErrorContains(t, err, "not found")

	_, role, err := initNomadAclRole(rt, map[string]*llx.RawData{"name": llx.StringData("operators")})
	require.NoError(t, err)
	assert.Equal(t, "e7a8d2c0-3b6c-4b26-8d9a-0f2b7c8e9a11", role.(*mqlNomadAclRole).Id.Data)
	_, role, err = initNomadAclRole(rt, map[string]*llx.RawData{"id": llx.StringData("e7a8d2c0-3b6c-4b26-8d9a-0f2b7c8e9a11")})
	require.NoError(t, err)
	assert.Equal(t, "operators", role.(*mqlNomadAclRole).Name.Data)
	_, _, err = initNomadAclRole(rt, map[string]*llx.RawData{
		"id":   llx.StringData("e7a8d2c0-3b6c-4b26-8d9a-0f2b7c8e9a11"),
		"name": llx.StringData("other"),
	})
	assert.ErrorContains(t, err, "not found", "an id and a name that disagree match nothing")
	_, _, err = initNomadAclRole(rt, map[string]*llx.RawData{})
	assert.Error(t, err)

	// the second token is on the second page, so a lookup that stopped at the
	// first page would miss it
	_, token, err := initNomadAclToken(rt, map[string]*llx.RawData{"accessorId": llx.StringData("1b5c9f7e-0000-4000-8000-000000000002")})
	require.NoError(t, err)
	assert.Equal(t, "1b5c9f7e-0000-4000-8000-000000000002", token.(*mqlNomadAclToken).AccessorId.Data)
	_, _, err = initNomadAclToken(rt, map[string]*llx.RawData{"accessorId": llx.StringData("unknown")})
	assert.ErrorContains(t, err, `nomad.aclToken with accessorId "unknown" not found`)
}

// Synthetic: from acl-roles.json and acl-tokens-page*.json. The ci token
// links to ops directly and to the operators role, which includes ops.
func TestAclReverseEdges(t *testing.T) {
	f := newFakeNomad(t)
	root := testRoot(t, f)
	policies := root.GetAclPolicies()
	require.NoError(t, policies.Error)
	anon := policies.Data[0].(*mqlNomadAclPolicy)
	ops := policies.Data[1].(*mqlNomadAclPolicy)

	tokens := ops.GetTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 1)
	assert.Equal(t, "ci", tokens.Data[0].(*mqlNomadAclToken).Name.Data)
	roles := ops.GetRoles()
	require.NoError(t, roles.Error)
	require.Len(t, roles.Data, 1)
	assert.Equal(t, "operators", roles.Data[0].(*mqlNomadAclRole).Name.Data)

	assert.Equal(t, []any{}, anon.GetTokens().Data, "a policy nothing links to has no tokens")
	assert.Equal(t, []any{}, anon.GetRoles().Data)

	role := root.GetAclRoles().Data[0].(*mqlNomadAclRole)
	rt := role.GetTokens()
	require.NoError(t, rt.Error)
	require.Len(t, rt.Data, 1)
	assert.Equal(t, "1b5c9f7e-0000-4000-8000-000000000002", rt.Data[0].(*mqlNomadAclToken).AccessorId.Data)
	assert.Equal(t, 2, f.hitCount("/v1/acl/tokens"), "the token list is read once, two pages")
}

// Synthetic: a token list the server refuses fails the reverse edge instead
// of reporting no tokens.
func TestAclReverseEdgesForbidden(t *testing.T) {
	f := newFakeNomad(t)
	f.respond("/v1/acl/tokens", 403, "Permission denied")
	ops := testRoot(t, f).GetAclPolicies().Data[1].(*mqlNomadAclPolicy)
	assert.Error(t, ops.GetTokens().Error)
}

// Synthetic: the cached auth method detail keeps no secret, only whether
// one is set.
func TestDecodeAuthMethodDetail(t *testing.T) {
	d := decodeAuthMethodDetail(&api.ACLAuthMethod{
		Name: "okta",
		Config: &api.ACLAuthMethodConfig{
			OIDCClientID:        "client",
			OIDCClientSecret:    "PLACEHOLDER-CLIENT-SECRET",
			OIDCClientAssertion: &api.OIDCClientAssertion{PrivateKey: &api.OIDCClientAssertionKey{PemKey: "PLACEHOLDER-PEM-KEY"}},
		},
	})
	assert.True(t, d.oidcClientSecretSet)
	assert.Equal(t, "client", d.oidcClientID)
	s := fmt.Sprintf("%+v", *d)
	assert.NotContains(t, s, "PLACEHOLDER-CLIENT-SECRET")
	assert.NotContains(t, s, "PLACEHOLDER-PEM-KEY")

	empty := decodeAuthMethodDetail(&api.ACLAuthMethod{Name: "jwt"})
	assert.False(t, empty.oidcClientSecretSet, "no config means no secret")
}
