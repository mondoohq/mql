// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/opensearch/connection"
)

// Measured: opensearchproject/opensearch 3.10.1, GET
// /_plugins/_security/api/securityconfig with two auth failure listeners, xff
// and API tokens configured, 2026-12-21. authc and authz trimmed to one realm.
const measuredSecurityConfig = `{"config":{"dynamic":{
  "api_tokens":{"enabled":true,"max_duration_seconds":86400,"max_tokens":20},
  "auth_failure_listeners":{
    "internal_authentication_backend_limiting":{"allowed_tries":7,"authentication_backend":"intern","block_expiry_seconds":300,"max_blocked_clients":1000,"max_tracked_clients":2000,"time_window_seconds":1800,"type":"username"},
    "ip_rate_limiting":{"allowed_tries":5,"block_expiry_seconds":600,"max_blocked_clients":100000,"max_tracked_clients":100000,"time_window_seconds":3600,"type":"ip"}
  },
  "authc":{"basic_internal_auth_domain":{"authentication_backend":{"config":{},"type":"intern"},"http_authenticator":{"challenge":true,"config":{},"type":"basic"},"http_enabled":true,"order":4}},
  "do_not_fail_on_forbidden":false,
  "http":{"anonymous_auth_enabled":false,"xff":{"enabled":true,"internalProxies":"10\\.0\\.0\\.\\d+","remoteIpHeader":"x-forwarded-for"}},
  "on_behalf_of":{"enabled":false}
}}}`

// Synthetic: a security config from before API tokens, with a listener that
// leaves every optional setting out; no target showed this.
const syntheticSecurityConfigNoTokens = `{"config":{"dynamic":{
  "auth_failure_listeners":{"bare":{"type":"ip"}},
  "authc":{},
  "http":{"anonymous_auth_enabled":true,"xff":{"enabled":false}}
}}}`

// Measured: opensearchproject/opensearch 3.10.1, GET
// /_plugins/_security/api/audit, 2026-12-21, categories trimmed.
const measuredAudit = `{"_readonly":[],"config":{"audit":{"enable_rest":true},"compliance":{"enabled":true},"enabled":true}}`

// Measured: opensearchproject/opensearch 3.10.1 started with
// plugins.security.restapi.password_validation_regex set, GET
// /_plugins/_security/dashboardsinfo, 2026-12-21.
const measuredDashboardsInfo = `{"user_name":"admin","not_fail_on_forbidden_enabled":false,"multitenancy_enabled":true,"password_validation_error_message":"Use 12 or more characters","password_validation_regex":"(?=.*[A-Z])(?=.*[^a-zA-Z\\d])(?=.*[0-9])(?=.*[a-z]).{12,}","api_tokens_enabled":true,"max_duration_seconds":86400}`

func securityTestCluster(t *testing.T, securityConfig, dashboardsInfo string) *mqlOpensearchCluster {
	t.Helper()
	runtime := newNodesTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(syntheticRootInfo))
		case "/_plugins/_security/api/securityconfig":
			_, _ = w.Write([]byte(securityConfig))
		case "/_plugins/_security/api/audit":
			_, _ = w.Write([]byte(measuredAudit))
		case pathSecurityDashboardsInfo:
			_, _ = w.Write([]byte(dashboardsInfo))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})
	cluster, err := CreateResource(runtime, "opensearch.cluster", map[string]*llx.RawData{
		"__id": llx.StringData("opensearch/cluster/test"),
	})
	mustNoErr(t, err)
	return cluster.(*mqlOpensearchCluster)
}

func TestSecurityPosture(t *testing.T) {
	sec, err := securityTestCluster(t, measuredSecurityConfig, measuredDashboardsInfo).security()
	mustNoErr(t, err)

	wantEqual(t, "XffEnabled", true, sec.XffEnabled.Data)
	wantEqual(t, "XffInternalProxies", `10\.0\.0\.\d+`, sec.XffInternalProxies.Data)
	wantEqual(t, "XffRemoteIpHeader", "x-forwarded-for", sec.XffRemoteIpHeader.Data)
	wantEqual(t, "ApiTokensEnabled", true, sec.ApiTokensEnabled.Data)
	wantEqual(t, "ApiTokensMaxDurationSeconds", int64(86400), sec.ApiTokensMaxDurationSeconds.Data)
	wantEqual(t, "ApiTokensMaxCount", int64(20), sec.ApiTokensMaxCount.Data)
	wantEqual(t, "EnabledAuthRealms", []any{"basic_internal_auth_domain"}, sec.EnabledAuthRealms.Data)

	regex, err := sec.passwordValidationRegex()
	mustNoErr(t, err)
	wantEqual(t, "passwordValidationRegex", `(?=.*[A-Z])(?=.*[^a-zA-Z\d])(?=.*[0-9])(?=.*[a-z]).{12,}`, regex)

	listeners := sec.AuthFailureListeners.Data
	if len(listeners) != 2 {
		t.Fatalf("want 2 auth failure listeners, got %d", len(listeners))
	}
	user := listeners[0].(*mqlOpensearchSecurityAuthFailureListener)
	ip := listeners[1].(*mqlOpensearchSecurityAuthFailureListener)
	wantEqual(t, "user.Name", "internal_authentication_backend_limiting", user.Name.Data)
	wantEqual(t, "user.Type", "username", user.Type.Data)
	wantEqual(t, "user.AuthenticationBackend", "intern", user.AuthenticationBackend.Data)
	wantEqual(t, "user.AllowedTries", int64(7), user.AllowedTries.Data)
	wantEqual(t, "user.TimeWindowSeconds", int64(1800), user.TimeWindowSeconds.Data)
	wantEqual(t, "user.BlockExpirySeconds", int64(300), user.BlockExpirySeconds.Data)
	wantEqual(t, "user.MaxBlockedClients", int64(1000), user.MaxBlockedClients.Data)
	wantEqual(t, "user.MaxTrackedClients", int64(2000), user.MaxTrackedClients.Data)
	wantEqual(t, "ip.Name", "ip_rate_limiting", ip.Name.Data)
	wantEqual(t, "ip.Type", "ip", ip.Type.Data)
	wantEqual(t, "ip.AllowedTries", int64(5), ip.AllowedTries.Data)
	// An ip listener names no authentication backend.
	wantEqual(t, "ip.AuthenticationBackend.State", plugin.StateIsSet|plugin.StateIsNull, ip.AuthenticationBackend.State)
	if user.MqlID() == ip.MqlID() {
		t.Errorf("listeners share the id %q", user.MqlID())
	}
}

func TestSecurityPostureAbsentSettings(t *testing.T) {
	// Synthetic: dashboards info without a password regex; no target showed this.
	sec, err := securityTestCluster(t, syntheticSecurityConfigNoTokens, `{"user_name":"admin"}`).security()
	mustNoErr(t, err)

	null := plugin.StateIsSet | plugin.StateIsNull
	wantEqual(t, "AnonymousAccessEnabled", true, sec.AnonymousAccessEnabled.Data)
	wantEqual(t, "XffEnabled", false, sec.XffEnabled.Data)
	wantEqual(t, "XffInternalProxies.State", null, sec.XffInternalProxies.State)
	wantEqual(t, "XffRemoteIpHeader.State", null, sec.XffRemoteIpHeader.State)
	wantEqual(t, "ApiTokensEnabled.State", null, sec.ApiTokensEnabled.State)
	wantEqual(t, "ApiTokensMaxDurationSeconds.State", null, sec.ApiTokensMaxDurationSeconds.State)
	wantEqual(t, "ApiTokensMaxCount.State", null, sec.ApiTokensMaxCount.State)

	_, err = sec.passwordValidationRegex()
	mustNoErr(t, err)
	wantEqual(t, "PasswordValidationRegex.State", null, sec.PasswordValidationRegex.State)

	listeners := sec.AuthFailureListeners.Data
	if len(listeners) != 1 {
		t.Fatalf("want 1 auth failure listener, got %d", len(listeners))
	}
	bare := listeners[0].(*mqlOpensearchSecurityAuthFailureListener)
	wantEqual(t, "bare.Type", "ip", bare.Type.Data)
	// Settings the configuration leaves out read null, not zero.
	wantEqual(t, "bare.AllowedTries.State", null, bare.AllowedTries.State)
	wantEqual(t, "bare.TimeWindowSeconds.State", null, bare.TimeWindowSeconds.State)
	wantEqual(t, "bare.BlockExpirySeconds.State", null, bare.BlockExpirySeconds.State)
	wantEqual(t, "bare.MaxBlockedClients.State", null, bare.MaxBlockedClients.State)
	wantEqual(t, "bare.MaxTrackedClients.State", null, bare.MaxTrackedClients.State)
}

func TestSecurityPluginActive(t *testing.T) {
	// Measured: opensearchproject/opensearch 3.10.1, GET
	// /_plugins/_security/health answered 200 with the plugin active, and 400
	// with plugins.security.disabled=true, 2026-12-21.
	on, err := securityPluginActive(nil)
	mustNoErr(t, err)
	wantEqual(t, "active", true, on)

	off, err := securityPluginActive(&connection.StatusError{Path: pathSecurityHealth, StatusCode: 400,
		Body: `{"error":"no handler found for uri [/_plugins/_security/health] and method [GET]"}`})
	mustNoErr(t, err)
	wantEqual(t, "disabled", false, off)

	// Synthetic: failures that say nothing about the plugin stay errors.
	transport := errors.New("connection refused")
	if _, err := securityPluginActive(transport); !errors.Is(err, transport) {
		t.Errorf("transport failure: want the error back, got %v", err)
	}
	if _, err := securityPluginActive(&connection.StatusError{Path: pathSecurityHealth, StatusCode: 502, Body: "Bad Gateway"}); err == nil {
		t.Error("a 502 from a proxy must not read as a disabled plugin")
	}
}

// Synthetic: a 403 on the audit configuration while the security configuration
// is readable.
func TestSecurityAuditRefused(t *testing.T) {
	cluster := func() *mqlOpensearchCluster {
		runtime := newNodesTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/":
				_, _ = w.Write([]byte(syntheticRootInfo))
			case "/_plugins/_security/api/securityconfig":
				_, _ = w.Write([]byte(measuredSecurityConfig))
			default:
				w.WriteHeader(http.StatusForbidden)
			}
		})
		res, err := CreateResource(runtime, "opensearch.cluster", map[string]*llx.RawData{
			"__id": llx.StringData("opensearch/cluster/test"),
		})
		mustNoErr(t, err)
		return res.(*mqlOpensearchCluster)
	}

	setStructuredErrors(t, false)
	sec, err := cluster().security()
	mustNoErr(t, err)
	wantEqual(t, "AuditLoggingEnabled.State", plugin.StateIsSet|plugin.StateIsNull, sec.AuditLoggingEnabled.State)

	setStructuredErrors(t, true)
	if _, err := cluster().security(); !errors.Is(err, llx.ErrForbidden) {
		t.Errorf("refused audit read = %v, want forbidden", err)
	}
}

// Synthetic: mappings in the shape of GET /_plugins/_security/api/rolesmapping.
func TestRoleMappings(t *testing.T) {
	runtime := newNodesTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(syntheticRootInfo))
			return
		}
		_, _ = w.Write([]byte(`{
  "all_access": {"hosts": ["*.example.com"], "users": ["*"], "backend_roles": ["admin"], "and_backend_roles": ["ops", "oncall"]},
  "readall": {"users": ["reader"]}
}`))
	})
	res, err := CreateResource(runtime, "opensearch.cluster", map[string]*llx.RawData{
		"__id": llx.StringData("opensearch/cluster/test"),
	})
	mustNoErr(t, err)
	list, err := res.(*mqlOpensearchCluster).roleMappings()
	mustNoErr(t, err)
	if len(list) != 2 {
		t.Fatalf("want 2 mappings, got %d", len(list))
	}
	all := list[0].(*mqlOpensearchRoleMapping)
	wantEqual(t, "Users", []any{"*"}, all.Users.Data)
	wantEqual(t, "Hosts", []any{"*.example.com"}, all.Hosts.Data)
	wantEqual(t, "BackendRoles", []any{"admin"}, all.BackendRoles.Data)
	wantEqual(t, "AndBackendRoles", []any{"ops", "oncall"}, all.AndBackendRoles.Data)
	wantEqual(t, "unset AndBackendRoles", []any{}, list[1].(*mqlOpensearchRoleMapping).AndBackendRoles.Data)
}
