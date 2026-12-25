// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Measured: Jenkins 2.580.3 in Docker, testdata/admin.json (the recording carries no date).
func TestRecordedAdmin_Security(t *testing.T) {
	runtime := newRecordedRuntime(t, "admin.json")
	res, err := NewResource(runtime, "jenkins.security", map[string]*llx.RawData{})
	require.NoError(t, err)
	sec := res.(*mqlJenkinsSecurity)

	assert.True(t, sec.GetSecurityEnabled().Data)
	assert.True(t, sec.GetCsrfProtectionEnabled().Data)
	assert.Equal(t, int64(50000), sec.GetAgentPort().Data)
}

func loadSecurityConfig(t *testing.T, fixture string) *securityConfig {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "casc", fixture))
	require.NoError(t, err)
	cfg, err := parseSecurityConfig(raw)
	require.NoError(t, err)
	return cfg
}

func grantsOf(t *testing.T, cfg *securityConfig) map[string][]string {
	t.Helper()
	grants, ok := cfg.permissionGrants()
	require.True(t, ok)
	res := map[string][]string{}
	for _, g := range grants {
		res[g.principalType+":"+g.principal] = g.permissions
	}
	return res
}

func boolPtr(b bool) *bool { return &b }

// The fixtures in testdata/casc are the exports of the Configuration as Code
// plugin (2146) on Jenkins 2.580.3 controllers in Docker, measured 2026-12-21,
// each configured through a Configuration as Code file.

// Measured: own user database without sign-up, global matrix, OWASP formatter,
// the default API token settings.
func TestParseSecurityConfig_GlobalMatrix(t *testing.T) {
	cfg := loadSecurityConfig(t, "global-matrix.yaml")

	assert.Equal(t, "local", cfg.securityRealm)
	assert.Equal(t, boolPtr(false), cfg.signupEnabled())
	assert.Equal(t, "globalMatrix", cfg.authorizationStrategy)
	assert.Equal(t, "rawHtml", cfg.markupFormatter)
	assert.Equal(t, boolPtr(false), cfg.unsafeHtmlAllowed())
	assert.Equal(t, boolPtr(false), cfg.legacyApiTokenCreationEnabled)
	assert.Equal(t, boolPtr(false), cfg.legacyApiTokenOnUserCreationEnabled)
	assert.Equal(t, boolPtr(true), cfg.apiTokenUsageStatisticsEnabled)
	assert.Equal(t, map[string][]string{
		"user:admin":          {"Overall/Administer"},
		"user:auditor":        {"Overall/SystemRead"},
		"group:authenticated": {"Job/Read", "Overall/Read"},
	}, grantsOf(t, cfg))
}

// Measured: sign-up allowed, logged-in users can do anything with anonymous
// read left at its default (the export leaves the attribute out), the Anything
// Goes Formatter, legacy tokens enabled.
func TestParseSecurityConfig_LoggedInAnonymousRead(t *testing.T) {
	cfg := loadSecurityConfig(t, "logged-in-anonymous-read.yaml")

	assert.Equal(t, boolPtr(true), cfg.signupEnabled())
	assert.Equal(t, "loggedInUsersCanDoAnything", cfg.authorizationStrategy)
	assert.Equal(t, "unsafe", cfg.markupFormatter)
	assert.Equal(t, boolPtr(true), cfg.unsafeHtmlAllowed())
	assert.Equal(t, boolPtr(true), cfg.legacyApiTokenCreationEnabled)
	assert.Equal(t, boolPtr(true), cfg.legacyApiTokenOnUserCreationEnabled)
	assert.Equal(t, boolPtr(false), cfg.apiTokenUsageStatisticsEnabled)
	assert.Equal(t, map[string][]string{
		"group:authenticated": {"Overall/Administer"},
		"user:anonymous":      {"Overall/Read"},
	}, grantsOf(t, cfg))
}

// Measured: logged-in users can do anything, anonymous read disabled.
func TestParseSecurityConfig_LoggedInNoAnonymousRead(t *testing.T) {
	cfg := loadSecurityConfig(t, "logged-in-no-anonymous-read.yaml")

	assert.Equal(t, map[string][]string{
		"group:authenticated": {"Overall/Administer"},
	}, grantsOf(t, cfg))
}

// Measured: security disabled. The export has neither securityRealm nor
// authorizationStrategy.
func TestParseSecurityConfig_Unsecured(t *testing.T) {
	cfg := loadSecurityConfig(t, "unsecured.yaml")

	assert.Equal(t, "none", cfg.securityRealm)
	assert.Nil(t, cfg.signupEnabled())
	assert.Equal(t, "unsecured", cfg.authorizationStrategy)
	assert.Equal(t, "plainText", cfg.markupFormatter)
	assert.Equal(t, boolPtr(false), cfg.unsafeHtmlAllowed())
	assert.Equal(t, map[string][]string{
		"user:anonymous": {"Overall/Administer"},
	}, grantsOf(t, cfg))
}

// Measured: project matrix with user, group and ambiguous entries.
func TestParseSecurityConfig_ProjectMatrix(t *testing.T) {
	cfg := loadSecurityConfig(t, "project-matrix.yaml")

	assert.Equal(t, "projectMatrix", cfg.authorizationStrategy)
	assert.Equal(t, map[string][]string{
		"user:admin":          {"Overall/Administer"},
		"user:anonymous":      {"Job/Read", "Overall/Read"},
		"group:authenticated": {"Overall/Read"},
		"userOrGroup:ops":     {"Overall/Administer"},
	}, grantsOf(t, cfg))
}

// Measured: role-based strategy with three global roles and an item role,
// which is not controller-wide and stays out.
func TestParseSecurityConfig_RoleBased(t *testing.T) {
	cfg := loadSecurityConfig(t, "role-based.yaml")

	assert.Equal(t, "roleBased", cfg.authorizationStrategy)
	assert.Equal(t, map[string][]string{
		"user:admin":          {"Overall/Administer"},
		"group:ops":           {"Overall/Administer"},
		"user:auditor":        {"Overall/SystemRead"},
		"user:anonymous":      {"Job/Read", "Overall/Read"},
		"group:authenticated": {"Job/Read", "Overall/Read"},
	}, grantsOf(t, cfg))
}

// Synthetic: the export format of older Matrix Authorization Strategy and
// Role-based Authorization Strategy versions; no target showed this.
func TestParseSecurityConfig_LegacyGrantFormats(t *testing.T) {
	matrix, err := parseSecurityConfig([]byte(`
jenkins:
  authorizationStrategy:
    globalMatrix:
      permissions:
        - "USER:Overall/Administer:admin"
        - "GROUP:Overall/Read:authenticated"
        - "Overall/Read:anonymous"
        - "EITHER:Job/Read:team:a"
        - "malformed"
`))
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{
		"user:admin":            {"Overall/Administer"},
		"group:authenticated":   {"Overall/Read"},
		"userOrGroup:anonymous": {"Overall/Read"},
		"userOrGroup:team:a":    {"Job/Read"},
	}, grantsOf(t, matrix))

	roles, err := parseSecurityConfig([]byte(`
jenkins:
  authorizationStrategy:
    roleBased:
      roles:
        global:
          - name: admin
            permissions: ["Overall/Administer"]
            assignments: ["alice"]
          - name: read
            permissions: ["Overall/Read"]
            entries:
              - either: "alice"
`))
	require.NoError(t, err)
	assert.Equal(t, map[string][]string{
		"userOrGroup:alice": {"Overall/Administer", "Overall/Read"},
	}, grantsOf(t, roles))
}

// Synthetic: strategies whose grants the configuration does not hold, an
// unknown formatter, a realm other than the own user database, and an
// answer that is not an export.
func TestParseSecurityConfig_Unknowns(t *testing.T) {
	cfg, err := parseSecurityConfig([]byte(`
jenkins:
  securityRealm:
    ldap:
      configurations:
        - server: ldap.example.com
  authorizationStrategy: legacy
  markupFormatter: markdown
`))
	require.NoError(t, err)
	assert.Equal(t, "ldap", cfg.securityRealm)
	assert.Nil(t, cfg.signupEnabled())
	_, ok := cfg.permissionGrants()
	assert.False(t, ok)
	assert.Nil(t, cfg.unsafeHtmlAllowed())
	assert.Nil(t, cfg.legacyApiTokenCreationEnabled)

	cfg.authorizationStrategy = "someOtherPluginStrategy"
	_, ok = cfg.permissionGrants()
	assert.False(t, ok)

	_, err = parseSecurityConfig([]byte("<html>login</html>"))
	assert.Error(t, err)
	_, err = parseSecurityConfig([]byte("other: {}\n"))
	assert.Error(t, err)
}
