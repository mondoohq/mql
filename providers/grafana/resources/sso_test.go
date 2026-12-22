// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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

// Measured: grafana/grafana 13.4.0 (Docker), 2026-12-09, GET /api/v1/sso-settings
// and /api/v1/sso-settings/saml with a Viewer service account token.
const settingsReadDenied = `{"accessErrorId":"ACE2634577252","message":"You'll need additional permissions to perform this action. Permissions needed: settings:read","title":"Access denied"}`

func TestSsoSettingsRefused(t *testing.T) {
	t.Run("403 without structured errors returns an empty list", func(t *testing.T) {
		setStructuredErrors(t, false)
		srv := statusServer(t, http.StatusForbidden, settingsReadDenied)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
		list, err := g.ssoSettings()
		require.NoError(t, err)
		assert.Empty(t, list)
	})
	t.Run("403 with structured errors is forbidden", func(t *testing.T) {
		setStructuredErrors(t, true)
		srv := statusServer(t, http.StatusForbidden, settingsReadDenied)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
		list, err := g.ssoSettings()
		assertForbidden(t, err, "settings:read")
		assert.Nil(t, list)
	})
	t.Run("404 with structured errors is an empty list", func(t *testing.T) {
		// Synthetic: a Grafana version without the SSO settings API.
		setStructuredErrors(t, true)
		srv := statusServer(t, http.StatusNotFound, `{"message":"Not found"}`)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
		list, err := g.ssoSettings()
		require.NoError(t, err)
		assert.Empty(t, list)
	})
}

func TestSamlSettingsRefused(t *testing.T) {
	t.Run("403 without structured errors returns SAML disabled", func(t *testing.T) {
		setStructuredErrors(t, false)
		srv := statusServer(t, http.StatusForbidden, settingsReadDenied)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
		saml, err := g.samlSettings()
		require.NoError(t, err)
		require.NotNil(t, saml)
		assert.False(t, saml.Enabled.Data)
	})
	t.Run("403 with structured errors is forbidden", func(t *testing.T) {
		setStructuredErrors(t, true)
		srv := statusServer(t, http.StatusForbidden, settingsReadDenied)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
		saml, err := g.samlSettings()
		assertForbidden(t, err, "settings:read")
		assert.Nil(t, saml)
	})
	t.Run("404 with structured errors returns SAML disabled", func(t *testing.T) {
		// Measured: grafana/grafana 13.4.0 (Docker), 2026-12-09, server admin
		// on an instance without SAML configured.
		setStructuredErrors(t, true)
		srv := statusServer(t, http.StatusNotFound, `{"statusCode":404,"messageId":"sso.notFound","message":"The provider was not found."}`)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
		saml, err := g.samlSettings()
		require.NoError(t, err)
		require.NotNil(t, saml)
		assert.False(t, saml.Enabled.Data)
	})
}

func TestInitGrafanaSsoSettings(t *testing.T) {
	// Measured: grafana/grafana 13.4.0 (Docker), 2026-12-21, server admin,
	// GET /api/v1/sso-settings, cut down to two providers and three settings.
	const body = `[{"id":"","provider":"github","settings":{"allowSignUp":true,"allowedOrganizations":"","enabled":false},"source":"system"},{"id":"","provider":"google","settings":{"allowSignUp":true,"allowedDomains":"","enabled":false},"source":"system"}]`

	lookup := func(t *testing.T, args map[string]*llx.RawData) (plugin.Resource, error) {
		srv := statusServer(t, http.StatusOK, body)
		_, res, err := initGrafanaSsoSettings(newTestRuntime(t, srv.URL), args)
		return res, err
	}

	t.Run("by provider", func(t *testing.T) {
		res, err := lookup(t, map[string]*llx.RawData{"provider": llx.StringData("google")})
		require.NoError(t, err)
		s, ok := res.(*mqlGrafanaSsoSettings)
		require.True(t, ok)
		assert.Equal(t, "google", s.Provider.Data)
		assert.Equal(t, "system", s.Source.Data)
		assert.True(t, s.AllowSignUp.Data)
	})
	t.Run("without a provider it names the list", func(t *testing.T) {
		_, err := lookup(t, map[string]*llx.RawData{})
		assert.ErrorContains(t, err, "grafana.ssoProviders")
	})
	t.Run("unknown provider is not found", func(t *testing.T) {
		_, err := lookup(t, map[string]*llx.RawData{"provider": llx.StringData("okta")})
		assert.ErrorContains(t, err, `"okta" not found`)
	})
}
