// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func decodeSsoSettings(t *testing.T, body string) grafanaSsoSettingsJSON {
	t.Helper()
	var s grafanaSsoSettingsJSON
	require.NoError(t, json.Unmarshal([]byte(body), &s))
	return s
}

func TestSsoSettingsSummary(t *testing.T) {
	tests := []struct {
		name           string
		body           string
		enabled        bool
		allowSignUp    bool
		hasRestriction bool
	}{
		{
			// Measured: grafana/grafana 13.4.0 (Docker), 2026-12-09, GET /api/v1/sso-settings,
			// github configured through GF_AUTH_GITHUB_* environment variables.
			name: "config file provider with allowed organizations",
			body: `{"id":"","provider":"github","source":"system","settings":{
				"allowSignUp":true,"allowedDomains":"","allowedGroups":"",
				"allowedOrganizations":"example-org other-org","enabled":true}}`,
			enabled: true, allowSignUp: true, hasRestriction: true,
		},
		{
			// Measured: grafana/grafana 13.4.0 (Docker), 2026-12-09, gitlab after
			// PUT /api/v1/sso-settings/gitlab in the form the Grafana UI saves.
			name: "database provider with JSON array strings",
			body: `{"id":"","provider":"gitlab","source":"database","settings":{
				"allowSignUp":true,"allowedDomains":"[\"example.com\"]","allowedGroups":"[]","enabled":true}}`,
			enabled: true, allowSignUp: true, hasRestriction: true,
		},
		{
			// Measured: grafana/grafana 13.4.0 (Docker), 2026-12-09, gitlab from
			// GF_AUTH_GITLAB_* with no allowed lists.
			name: "no restriction and sign-up off",
			body: `{"id":"","provider":"gitlab","source":"system","settings":{
				"allowSignUp":false,"allowedDomains":"","allowedGroups":"","enabled":true}}`,
			enabled: true, allowSignUp: false, hasRestriction: false,
		},
		{
			// Synthetic: the UI saves an empty selection as "[]"; no target showed it on its own.
			name: "empty JSON arrays are no restriction",
			body: `{"provider":"azuread","source":"database","settings":{
				"allowedDomains":"[]","allowedGroups":"[ ]","allowedOrganizations":"  "}}`,
			hasRestriction: false,
		},
		{
			// Synthetic: settings written through the API as real JSON arrays.
			name:           "JSON array value",
			body:           `{"provider":"okta","source":"database","settings":{"allowedGroups":["admins"]}}`,
			hasRestriction: true,
		},
		{
			// Synthetic: snake_case keys are still read.
			name: "snake_case keys",
			body: `{"provider":"github","source":"system","settings":{
				"enabled":"true","allow_sign_up":true,"allowed_domains":"example.com"}}`,
			enabled: true, allowSignUp: true, hasRestriction: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := decodeSsoSettings(t, tt.body)
			enabled, allowSignUp, hasRestriction := ssoSettingsSummary(s.Settings)
			assert.Equal(t, tt.enabled, enabled, "enabled")
			assert.Equal(t, tt.allowSignUp, allowSignUp, "allowSignUp")
			assert.Equal(t, tt.hasRestriction, hasRestriction, "hasDomainRestriction")
		})
	}
}

func TestApplySamlSettings(t *testing.T) {
	// Synthetic: SAML is Enterprise-only, so no target returned it. The keys
	// follow SSOSettings.MarshalJSON (lowerCamelCase of the [auth.saml] options),
	// as measured for the OAuth providers on grafana/grafana 13.4.0.
	body := `{"id":"1","provider":"saml","source":"database","settings":{
		"enabled":true,"signatureAlgorithm":"rsa-sha256","singleLogout":true,
		"allowIdpInitiated":true,"allowSignUp":true,
		"allowedOrganizations":"[\"eng\",\"ops\"]","skipOrgRoleSync":true}}`

	args := map[string]*llx.RawData{}
	applySamlSettings(args, decodeSsoSettings(t, body))

	assert.Equal(t, true, args["enabled"].Value)
	assert.Equal(t, "database", args["source"].Value)
	assert.Equal(t, "rsa-sha256", args["signatureAlgorithm"].Value)
	assert.Equal(t, true, args["signRequests"].Value)
	assert.Equal(t, true, args["singleLogoutEnabled"].Value)
	assert.Equal(t, true, args["allowIdpInitiated"].Value)
	assert.Equal(t, true, args["allowSignUp"].Value)
	assert.Equal(t, "eng,ops", args["allowedOrganizations"].Value)
	assert.Equal(t, true, args["skipOrgRoleSync"].Value)

	// Synthetic: no signature algorithm means Grafana does not sign requests.
	args = map[string]*llx.RawData{}
	applySamlSettings(args, decodeSsoSettings(t, `{"provider":"saml","source":"system","settings":{"enabled":true,"signatureAlgorithm":""}}`))
	assert.Equal(t, "", args["signatureAlgorithm"].Value)
	assert.Equal(t, false, args["signRequests"].Value)
	assert.Equal(t, "", args["allowedOrganizations"].Value)
}

func TestListFromAny(t *testing.T) {
	tests := []struct {
		name string
		in   any
		want []string
	}{
		{"nil", nil, []string{}},
		{"empty string", "", []string{}},
		{"empty JSON array string", "[]", []string{}},
		{"JSON array string", `["a.com", "b.com"]`, []string{"a.com", "b.com"}},
		{"space separated", "example-org other-org", []string{"example-org", "other-org"}},
		{"comma separated", "a, b,,c", []string{"a", "b", "c"}},
		{"array", []any{"x", "", 3, "y"}, []string{"x", "y"}},
		{"bracketed non-JSON falls back to splitting", "[a b]", []string{"[a", "b]"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, listFromAny(tt.in))
		})
	}
}
