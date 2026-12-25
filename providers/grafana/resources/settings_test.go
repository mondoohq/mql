// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Measured: grafana/grafana 13.4.0 (Docker, OSS), 2026-12-09, server admin
// with basic auth, started with GF_SERVER_MIN_TLS_VERSION=TLS1.3,
// GF_SMTP_ENABLED=true and GF_SMTP_STARTTLS_POLICY=MandatoryStartTLS. Trimmed
// to the keys the resource reads plus neighbors.
const adminSettingsServerAdmin = `{
 "server": {"cert_file": "", "cert_key": "", "http_port": "3000", "min_tls_version": "TLS1.3", "protocol": "http"},
 "database": {"host": "127.0.0.1:3306", "password": "", "ssl_mode": "disable", "type": "sqlite3"},
 "smtp": {"enabled": "true", "host": "localhost:25", "skip_verify": "false", "startTLS_policy": "MandatoryStartTLS"}
}`

// Measured: same instance, service account token with the Admin organization
// role. Grafana answers 200 with the smtp section only.
const adminSettingsOrgAdmin = `{"smtp":{"cert_file":"","ehlo_identity":"","enable_tracing":"false","enabled":"true","from_address":"admin@grafana.localhost","from_name":"Grafana","host":"localhost:25","key_file":"","password":"","skip_verify":"false","startTLS_policy":"MandatoryStartTLS","user":""}}`

// Measured: same instance, service account token with the Viewer role.
const adminSettingsDenied = `{"accessErrorId":"ACE1631225554","message":"You'll need additional permissions to perform this action. Permissions needed: settings:read","title":"Access denied"}`

func TestDecodeGrafanaSettings(t *testing.T) {
	s, err := decodeGrafanaSettings(strings.NewReader(adminSettingsServerAdmin))
	require.NoError(t, err)

	v, ok := s.lookup("server", "min_tls_version")
	assert.True(t, ok)
	assert.Equal(t, "TLS1.3", v)
	v, ok = s.lookup("smtp", "startTLS_policy")
	assert.True(t, ok)
	assert.Equal(t, "MandatoryStartTLS", v)

	// An empty value is present, not absent.
	v, ok = s.lookup("server", "cert_file")
	assert.True(t, ok)
	assert.Equal(t, "", v)

	_, ok = s.lookup("server", "no_such_key")
	assert.False(t, ok)
	_, ok = s.lookup("no_such_section", "protocol")
	assert.False(t, ok)

	_, err = decodeGrafanaSettings(strings.NewReader(`[]`))
	assert.Error(t, err)
}

func TestGrafanaSettingsLookupBool(t *testing.T) {
	// Synthetic: values Grafana does not emit for these keys.
	s := grafanaSettings{"smtp": {"enabled": "true", "skip_verify": "false", "odd": "maybe"}}
	b, ok := s.lookupBool("smtp", "enabled")
	assert.True(t, ok)
	assert.True(t, b)
	b, ok = s.lookupBool("smtp", "skip_verify")
	assert.True(t, ok)
	assert.False(t, b)
	_, ok = s.lookupBool("smtp", "odd")
	assert.False(t, ok, "an unparseable value must not read as false")
	_, ok = s.lookupBool("smtp", "missing")
	assert.False(t, ok)
}

func TestAdminSettingsFields(t *testing.T) {
	t.Run("server admin sees every section", func(t *testing.T) {
		srv := statusServer(t, http.StatusOK, adminSettingsServerAdmin)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}

		v, err := g.serverProtocol()
		require.NoError(t, err)
		assert.Equal(t, "http", v)
		v, err = g.serverMinTlsVersion()
		require.NoError(t, err)
		assert.Equal(t, "TLS1.3", v)
		v, err = g.databaseType()
		require.NoError(t, err)
		assert.Equal(t, "sqlite3", v)
		v, err = g.databaseSslMode()
		require.NoError(t, err)
		assert.Equal(t, "disable", v)
		v, err = g.smtpStartTlsPolicy()
		require.NoError(t, err)
		assert.Equal(t, "MandatoryStartTLS", v)
		b, err := g.smtpEnabled()
		require.NoError(t, err)
		assert.True(t, b)
		b, err = g.smtpSkipVerify()
		require.NoError(t, err)
		assert.False(t, b)
		assert.False(t, g.SmtpSkipVerify.IsNull())
	})

	t.Run("organization admin reads smtp, server and database are null", func(t *testing.T) {
		srv := statusServer(t, http.StatusOK, adminSettingsOrgAdmin)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}

		_, err := g.serverMinTlsVersion()
		require.NoError(t, err)
		assert.True(t, g.ServerMinTlsVersion.IsNull())
		_, err = g.databaseSslMode()
		require.NoError(t, err)
		assert.True(t, g.DatabaseSslMode.IsNull())

		v, err := g.smtpStartTlsPolicy()
		require.NoError(t, err)
		assert.Equal(t, "MandatoryStartTLS", v)
		assert.False(t, g.SmtpStartTlsPolicy.IsNull())
	})

	t.Run("403 is forbidden", func(t *testing.T) {
		srv := statusServer(t, http.StatusForbidden, adminSettingsDenied)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
		_, err := g.serverProtocol()
		assertForbidden(t, err, "settings:read")
	})

	t.Run("401 is unauthenticated", func(t *testing.T) {
		// Measured: same instance, basic auth with a wrong password.
		srv := statusServer(t, http.StatusUnauthorized, `{"extra":null,"message":"Invalid username or password","messageId":"password-auth.failed","statusCode":401,"traceID":""}`)
		g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
		_, err := g.smtpEnabled()
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
	})
}

func TestAdminSettingsFetchedOnce(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		_, _ = w.Write([]byte(adminSettingsServerAdmin))
	}))
	t.Cleanup(srv.Close)
	g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
	_, err := g.serverProtocol()
	require.NoError(t, err)
	_, err = g.databaseSslMode()
	require.NoError(t, err)
	_, err = g.smtpEnabled()
	require.NoError(t, err)
	assert.Equal(t, 1, calls)
}

func TestDatabaseSettingsFromURL(t *testing.T) {
	tests := []struct {
		name, section     string
		wantType, wantSSL string
	}{
		// Measured: grafana/grafana 13.4.0 (Docker) with GF_DATABASE_URL set,
		// 2026-12-21. Grafana logged dbtype=postgres.
		{"postgres url", `{"type":"sqlite3","url":"postgres://postgres:xxxxx@edge-postgres:5432/grafana?sslmode=disable","ssl_mode":"disable"}`, "postgres", "disable"},
		// Synthetic: no target showed these.
		{"sslmode in the url wins", `{"type":"sqlite3","url":"postgres://db/grafana?sslmode=verify-full","ssl_mode":"disable"}`, "postgres", "verify-full"},
		{"url without sslmode", `{"type":"sqlite3","url":"mysql://db/grafana","ssl_mode":"true"}`, "mysql", "true"},
		{"no url", `{"type":"mysql","url":"","ssl_mode":"skip-verify"}`, "mysql", "skip-verify"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := statusServer(t, http.StatusOK, `{"database":`+tt.section+`}`)
			g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
			got, err := g.databaseType()
			require.NoError(t, err)
			assert.Equal(t, tt.wantType, got)
			got, err = g.databaseSslMode()
			require.NoError(t, err)
			assert.Equal(t, tt.wantSSL, got)
		})
	}
}

// Synthetic: the auth.anonymous section with the keys of Grafana's defaults.ini.
func TestAnonymousAccess(t *testing.T) {
	srv := statusServer(t, http.StatusOK, `{"auth.anonymous":{"enabled":"true","org_name":"Acme","org_role":"Viewer"}}`)
	g := &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
	assert.True(t, g.GetAnonymousAccessEnabled().Data)
	assert.Equal(t, "Viewer", g.GetAnonymousAccessRole().Data)
	assert.Equal(t, "Acme", g.GetAnonymousAccessOrganizationName().Data)

	// Measured body: an organization admin gets the smtp section only.
	srv = statusServer(t, http.StatusOK, adminSettingsOrgAdmin)
	g = &mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}
	enabled := g.GetAnonymousAccessEnabled()
	require.NoError(t, enabled.Error)
	assert.True(t, enabled.IsNull(), "an unreadable section is null, not off")
	assert.True(t, g.GetAnonymousAccessRole().IsNull())
	assert.True(t, g.GetAnonymousAccessOrganizationName().IsNull())
}
