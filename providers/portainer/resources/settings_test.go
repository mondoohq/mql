// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// settingsBoolFields lists every boolean field of portainer.settings.
var settingsBoolFields = []string{
	"enableTelemetry",
	"trustOnFirstConnect",
	"enableEdgeComputeFeatures",
	"allowPrivilegedModeForRegularUsers",
	"allowBindMountsForRegularUsers",
	"allowDeviceMappingForRegularUsers",
	"allowHostNamespaceForRegularUsers",
	"allowContainerCapabilitiesForRegularUsers",
	"allowStackManagementForRegularUsers",
	"allowVolumeBrowserForRegularUsers",
	"disableKubeShell",
	"disableKubeconfigDownload",
	"disableKubeRolesSync",
	"enforceEdgeId",
	"displayExternalContributors",
	"isDockerDesktopExtension",
}

func TestDecodeSettings(t *testing.T) {
	// Measured: Portainer CE 2.45.6, 2026-12-18. The body is GET /api/settings
	// of a freshly initialized server, read with curl. It reports only three
	// of the resource's booleans; the regular-user container controls, the
	// Kubernetes switches and telemetry are not in it at all.
	t.Run("CE 2.45.6 omits most booleans", func(t *testing.T) {
		body, err := os.ReadFile("testdata/settings-ce-2.45.6.json")
		require.NoError(t, err)

		got, err := decodeSettings(body)
		require.NoError(t, err)

		reported := map[string]*llx.RawData{
			"trustOnFirstConnect":       llx.BoolData(false),
			"enableEdgeComputeFeatures": llx.BoolData(false),
			"enforceEdgeId":             llx.BoolData(true),
		}
		for _, field := range settingsBoolFields {
			want, ok := reported[field]
			if !ok {
				// not reported must stay null: false would claim the server
				// forbids what it said nothing about
				want = llx.NilData
			}
			assert.Equal(t, want, got[field], field)
		}

		assert.Equal(t, llx.StringData("internal"), got["authenticationMethod"])
		assert.Equal(t, llx.IntData(12), got["requiredPasswordLength"])
		assert.Equal(t, llx.StringData("8h"), got["userSessionTimeout"])
		assert.Equal(t, llx.StringData("0"), got["kubeconfigExpiry"])
		assert.Equal(t, llx.StringData("portainer/kubectl-shell:2.45.6"), got["kubectlShellImage"])
		assert.Equal(t, llx.StringData("https://charts.bitnami.com/bitnami"), got["helmRepositoryUrl"])
		assert.Equal(t, llx.StringData("5m"), got["snapshotInterval"])
		assert.Equal(t, llx.IntData(5), got["edgeAgentCheckinInterval"])
	})

	// Synthetic: a version that reports every boolean, all true; no target
	// showed this.
	t.Run("reported true", func(t *testing.T) {
		got, err := decodeSettings([]byte(`{
			"EnableTelemetry": true, "TrustOnFirstConnect": true, "EnableEdgeComputeFeatures": true,
			"AllowPrivilegedModeForRegularUsers": true, "AllowBindMountsForRegularUsers": true,
			"AllowDeviceMappingForRegularUsers": true, "AllowHostNamespaceForRegularUsers": true,
			"AllowContainerCapabilitiesForRegularUsers": true, "AllowStackManagementForRegularUsers": true,
			"AllowVolumeBrowserForRegularUsers": true, "DisableKubeShell": true,
			"DisableKubeconfigDownload": true, "DisableKubeRolesSync": true, "EnforceEdgeID": true,
			"DisplayExternalContributors": true, "IsDockerDesktopExtension": true
		}`))
		require.NoError(t, err)
		for _, field := range settingsBoolFields {
			assert.Equal(t, llx.BoolData(true), got[field], field)
		}
	})

	// Synthetic: a version that reports every boolean, all false; no target
	// showed this. A reported false must stay false, not become null.
	t.Run("reported false", func(t *testing.T) {
		got, err := decodeSettings([]byte(`{
			"EnableTelemetry": false, "TrustOnFirstConnect": false, "EnableEdgeComputeFeatures": false,
			"AllowPrivilegedModeForRegularUsers": false, "AllowBindMountsForRegularUsers": false,
			"AllowDeviceMappingForRegularUsers": false, "AllowHostNamespaceForRegularUsers": false,
			"AllowContainerCapabilitiesForRegularUsers": false, "AllowStackManagementForRegularUsers": false,
			"AllowVolumeBrowserForRegularUsers": false, "DisableKubeShell": false,
			"DisableKubeconfigDownload": false, "DisableKubeRolesSync": false, "EnforceEdgeID": false,
			"DisplayExternalContributors": false, "IsDockerDesktopExtension": false
		}`))
		require.NoError(t, err)
		for _, field := range settingsBoolFields {
			assert.Equal(t, llx.BoolData(false), got[field], field)
		}
	})

	// Synthetic: an explicit JSON null is not a reported value; no target
	// showed this.
	t.Run("explicit null", func(t *testing.T) {
		got, err := decodeSettings([]byte(`{"AllowPrivilegedModeForRegularUsers": null}`))
		require.NoError(t, err)
		assert.Equal(t, llx.NilData, got["allowPrivilegedModeForRegularUsers"])
	})

	// Measured: Portainer CE 2.45.6, 2026-12-21, default configuration (no
	// AGENT_SECRET, internal authentication, LDAP never configured). Same
	// fixture as above; the LDAP block holds the server's defaults.
	t.Run("CE 2.45.6 default transport settings", func(t *testing.T) {
		body, err := os.ReadFile("testdata/settings-ce-2.45.6.json")
		require.NoError(t, err)
		got, err := decodeSettings(body)
		require.NoError(t, err)

		assert.Equal(t, llx.BoolData(false), got["forceSecureCookies"])
		assert.Equal(t, llx.BoolData(false), got["agentSecretSet"])
		assert.Equal(t, llx.StringData(""), got["ldapServer"])
		assert.Equal(t, llx.BoolData(false), got["ldapStartTlsEnabled"])
		assert.Equal(t, llx.BoolData(false), got["ldapTlsEnabled"])
		assert.Equal(t, llx.BoolData(false), got["ldapTlsSkipVerify"])
		assert.Equal(t, llx.BoolData(true), got["ldapAnonymousBindEnabled"])
	})

	// Measured: Portainer CE 2.45.6, 2026-12-21, started with AGENT_SECRET,
	// then ForceSecureCookies, LDAP with StartTLS and a reader account, and
	// LDAP authentication set through PUT /api/settings. GET /api/settings
	// returns the agent secret in clear text; the fixture replaces it with a
	// placeholder of its own.
	t.Run("CE 2.45.6 hardened", func(t *testing.T) {
		body, err := os.ReadFile("testdata/settings-ce-2.45.6-hardened.json")
		require.NoError(t, err)
		got, err := decodeSettings(body)
		require.NoError(t, err)

		assert.Equal(t, llx.StringData("ldap"), got["authenticationMethod"])
		assert.Equal(t, llx.BoolData(true), got["forceSecureCookies"])
		assert.Equal(t, llx.BoolData(true), got["agentSecretSet"])
		assert.Equal(t, llx.StringData("ldap.example.com:389"), got["ldapServer"])
		assert.Equal(t, llx.BoolData(true), got["ldapStartTlsEnabled"])
		assert.Equal(t, llx.BoolData(false), got["ldapTlsEnabled"])
		assert.Equal(t, llx.BoolData(false), got["ldapTlsSkipVerify"])
		assert.Equal(t, llx.BoolData(false), got["ldapAnonymousBindEnabled"])

		// the secret itself must not reach any field
		for field, v := range got {
			assert.NotEqual(t, "redacted-non-empty", v.Value, field)
		}
	})

	// Synthetic: a version that reports none of these settings; no target
	// showed this. Not reported must stay null.
	t.Run("transport settings not reported", func(t *testing.T) {
		got, err := decodeSettings([]byte(`{"AuthenticationMethod": 1}`))
		require.NoError(t, err)
		for _, field := range []string{
			"forceSecureCookies", "agentSecretSet", "ldapServer", "ldapStartTlsEnabled",
			"ldapTlsEnabled", "ldapTlsSkipVerify", "ldapAnonymousBindEnabled",
		} {
			assert.Equal(t, llx.NilData, got[field], field)
		}
	})

	// Synthetic: LDAP over LDAPS with verification off; no target showed this.
	t.Run("ldaps without verification", func(t *testing.T) {
		got, err := decodeSettings([]byte(`{"LDAPSettings": {"URL": "ldap.example.com:636", "TLSConfig": {"TLS": true, "TLSSkipVerify": true}}}`))
		require.NoError(t, err)
		assert.Equal(t, llx.BoolData(true), got["ldapTlsEnabled"])
		assert.Equal(t, llx.BoolData(true), got["ldapTlsSkipVerify"])
		assert.Equal(t, llx.NilData, got["ldapStartTlsEnabled"])
	})

	// Synthetic: a body that is not JSON; no target showed this.
	t.Run("malformed", func(t *testing.T) {
		_, err := decodeSettings([]byte(`<html>`))
		assert.Error(t, err)
	})
}
