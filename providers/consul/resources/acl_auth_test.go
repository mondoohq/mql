// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	consulapi "github.com/hashicorp/consul/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFilterAuthMethodConfigDropsSecrets(t *testing.T) {
	// Synthetic: from https://developer.hashicorp.com/consul/docs/security/acl/auth-methods/kubernetes
	// and https://developer.hashicorp.com/consul/docs/security/acl/auth-methods/oidc
	kubernetes := map[string]any{
		"Host":              "https://192.0.2.42:8443",
		"CACert":            "-----BEGIN CERTIFICATE-----\nMIIC...\n-----END CERTIFICATE-----",
		"ServiceAccountJWT": "eyJhbGciOiJSUzI1NiIsImtpZCI6IiJ9.secret-part",
		"MapNamespaces":     true,
	}
	oidc := map[string]any{
		"OIDCDiscoveryURL":    "https://example.okta.com/oauth2/default",
		"OIDCClientID":        "0oa1abcdefg",
		"OIDCClientSecret":    "very-secret-client-secret",
		"BoundAudiences":      []any{"0oa1abcdefg"},
		"AllowedRedirectURIs": []any{"http://localhost:8550/oidc/callback"},
		"ClaimMappings":       map[string]any{"http://example.com/first_name": "first_name"},
	}

	k8s := filterAuthMethodConfig(kubernetes)
	assert.Equal(t, "https://192.0.2.42:8443", k8s["Host"])
	assert.Equal(t, true, k8s["MapNamespaces"])
	assert.NotContains(t, k8s, "ServiceAccountJWT")

	o := filterAuthMethodConfig(oidc)
	assert.Equal(t, "0oa1abcdefg", o["OIDCClientID"])
	assert.Equal(t, []any{"0oa1abcdefg"}, o["BoundAudiences"])
	assert.NotContains(t, o, "OIDCClientSecret")

	// sweep the whole rendered output, not only the known keys
	for _, rendered := range []map[string]any{k8s, o} {
		raw, err := json.Marshal(rendered)
		require.NoError(t, err)
		assert.NotContains(t, string(raw), "secret-part")
		assert.NotContains(t, string(raw), "very-secret-client-secret")
	}

	// an unknown key a future release adds stays hidden
	assert.Empty(t, filterAuthMethodConfig(map[string]any{"NewSecretThing": "x"}))
	// a key present with a null value is absent rather than null
	assert.NotContains(t, filterAuthMethodConfig(map[string]any{"Host": nil}), "Host")
	assert.Empty(t, filterAuthMethodConfig(nil))
}

func TestAuthMethodIDCarriesNamespaceAndPartition(t *testing.T) {
	// Synthetic: two Enterprise namespaces may each define a method named "jwt"
	a := authMethodID("default", "team-a", "jwt")
	b := authMethodID("default", "team-b", "jwt")
	c := authMethodID("other", "team-a", "jwt")
	assert.NotEqual(t, a, b)
	assert.NotEqual(t, a, c)
	// a separator inside a value must not produce another pairing's key
	assert.NotEqual(t, authMethodID("a/b", "c", "d"), authMethodID("a", "b/c", "d"))
}

func TestBindVarsDict(t *testing.T) {
	assert.Equal(t, map[string]any{}, bindVarsDict(nil))
	assert.Equal(t, map[string]any{}, bindVarsDict(&consulapi.ACLTemplatedPolicyVariables{}))
	assert.Equal(t, map[string]any{"name": "web"}, bindVarsDict(&consulapi.ACLTemplatedPolicyVariables{Name: "web"}))
}

func TestAuthMethodAndBindingRuleListDecode(t *testing.T) {
	// Synthetic: from https://developer.hashicorp.com/consul/api-docs/acl/auth-methods#list-auth-methods
	// and https://developer.hashicorp.com/consul/api-docs/acl/binding-rules#list-binding-rules
	client := newRoutedClient(t, map[string]routedResponse{
		"/v1/acl/auth-methods": {body: `[
		  {"Name":"minikube-1","Type":"kubernetes","Description":"minikube auth method",
		   "MaxTokenTTL":"8m0s","TokenLocality":"global","CreateIndex":15,"ModifyIndex":224},
		  {"Name":"minikube-2","Type":"kubernetes","Description":"minikube auth method",
		   "CreateIndex":15,"ModifyIndex":224}
		]`},
		"/v1/acl/binding-rules": {body: `[
		  {"ID":"000ed53c-e2d3-e7e6-31a5-c19bc729f700","Description":"example rule",
		   "AuthMethod":"minikube-1","Selector":"serviceaccount.namespace==default",
		   "BindType":"service","BindName":"{{ serviceaccount.name }}","CreateIndex":17,"ModifyIndex":17},
		  {"ID":"b4f0a0a3-69f2-7a4f-6bef-326034ace9fa","Description":"templated",
		   "AuthMethod":"minikube-2","Selector":"","BindType":"templated-policy",
		   "BindName":"builtin/service","BindVars":{"Name":"${serviceaccount.name}"},"CreateIndex":18,"ModifyIndex":18}
		]`},
	})

	methods, _, err := client.ACL().AuthMethodList(nil)
	require.NoError(t, err)
	require.Len(t, methods, 2)
	assert.Equal(t, int64(480), durationSeconds(methods[0].MaxTokenTTL))
	assert.Equal(t, "global", methods[0].TokenLocality)
	// an unset ceiling reads zero rather than failing the decode
	assert.Equal(t, int64(0), durationSeconds(methods[1].MaxTokenTTL))
	assert.Equal(t, int64(90), durationSeconds(90*time.Second+500*time.Millisecond))

	rules, _, err := client.ACL().BindingRuleList("", nil)
	require.NoError(t, err)
	require.Len(t, rules, 2)
	assert.Equal(t, "minikube-1", rules[0].AuthMethod)
	assert.Equal(t, consulapi.BindingRuleBindTypeService, rules[0].BindType)
	assert.Equal(t, map[string]any{}, bindVarsDict(rules[0].BindVars))
	assert.Equal(t, map[string]any{"name": "${serviceaccount.name}"}, bindVarsDict(rules[1].BindVars))
}

func TestAuthMethodListOnACLDisabledAgent(t *testing.T) {
	// Synthetic: an agent with ACLs off answers every ACL endpoint 401 with
	// this body (same answer as the token list measured on Consul 1.20.1)
	client := newRoutedClient(t, map[string]routedResponse{
		"/v1/acl/auth-methods": {status: 401, body: aclDisabledMessage},
	})
	_, _, err := client.ACL().AuthMethodList(nil)
	require.Error(t, err)
	assert.True(t, isACLSystemDisabled(err))
}
