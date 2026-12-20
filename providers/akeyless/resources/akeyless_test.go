// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/akeyless/connection"
)

// fakeAPI answers the Akeyless v2 commands the provider calls. Every answer
// below is synthetic, shaped after the API models the vendor publishes with
// its Go SDK (https://github.com/akeylesslabs/akeyless-go/tree/master/docs);
// each fixture names the model it follows. No live account was available.
var fakeAPI = map[string]string{
	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/AuthOutput.md
	"auth": `{"token": "t-test-token"}`,

	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/ListAuthMethodsOutput.md
	// and AuthMethod.md, AuthMethodAccessInfo.md, AuthMethodRoleAssociation.md
	"list-auth-methods": `{"auth_methods": [
	  {
	    "auth_method_id": 1001,
	    "auth_method_name": "/ci/github-oidc",
	    "auth_method_access_id": "p-oidc0001",
	    "description": "GitHub Actions",
	    "delete_protection": true,
	    "is_approved": true,
	    "creation_date": "2025-03-01T10:00:00Z",
	    "modification_date": "2025-04-01T10:00:00Z",
	    "access_date": "0001-01-01T00:00:00Z",
	    "associated_gw_ids": [7],
	    "expiration_events": [{"seconds_before": 86400}],
	    "access_info": {
	      "rules_type": "oidc",
	      "access_expires": 1767225600,
	      "cidr_whitelist": "10.0.0.0/8, 192.168.1.0/24",
	      "gw_cidr_whitelist": "",
	      "jwt_ttl": 60,
	      "force_sub_claims": true,
	      "audit_logs_claims": ["repository"],
	      "product_types": ["sm"],
	      "allowed_client_type": ["cli"],
	      "enforce_client_type": true,
	      "oidc_access_rules": {
	        "issuer": "https://token.actions.githubusercontent.com",
	        "client_id": "abc",
	        "client_secret": "do-not-expose",
	        "unique_identifier": "sub",
	        "bound_claims": [{"name": "repository", "values": ["acme/app"]}]
	      }
	    },
	    "auth_method_roles_assoc": [
	      {"assoc_id": "ras-1", "role_name": "/deployers", "role_id": 2001,
	       "auth_method_sub_claims": {"repository": ["acme/app"]},
	       "is_sub_claims_case_sensitive": true}
	    ]
	  },
	  {
	    "auth_method_id": 1002,
	    "auth_method_name": "/admin-key",
	    "auth_method_access_id": "p-apikey02",
	    "access_info": {
	      "rules_type": "api_key",
	      "access_expires": 0,
	      "cidr_whitelist": "",
	      "api_key_access_rules": {"alg": "RS256", "key": "do-not-expose"}
	    }
	  }
	]}`,

	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/ListRolesOutput.md
	// and Role.md, Rules.md, PathRule.md, RoleAuthMethodAssociation.md.
	// "some-new-rule" stands for a rule type this provider does not know.
	"list-roles": `{"roles": [
	  {
	    "role_id": 2001,
	    "role_name": "/deployers",
	    "comment": "CI deploy access",
	    "delete_protection": false,
	    "creation_date": "2025-03-01T10:00:00Z",
	    "rules": {"admin": true, "path_rules": [
	      {"type": "item-rule", "path": "/prod/*", "capabilities": ["read", "list"]},
	      {"type": "item-rule", "path": "/prod/root/*", "capabilities": ["deny"]},
	      {"type": "search-rule", "path": "/self", "capabilities": ["read"]},
	      {"type": "reports-rule", "path": "/*", "capabilities": ["read"]},
	      {"type": "some-new-rule", "path": "/*", "capabilities": ["read"]}
	    ]},
	    "role_auth_methods_assoc": [
	      {"assoc_id": "ras-1", "auth_method_name": "/ci/github-oidc",
	       "auth_method_access_id": "p-oidc0001",
	       "auth_method_sub_claims": {"repository": ["acme/app"]},
	       "sub_claims_case_sensitive": true}
	    ]
	  }
	]}`,

	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/ListTargetsOutput.md
	// and Target.md, TargetItemAssociation.md
	"list-targets": `{"targets": [
	  {
	    "target_id": 3001,
	    "target_name": "/targets/prod-db",
	    "target_type": "db",
	    "target_sub_type": "postgres",
	    "comment": "production database",
	    "protection_key_name": "/keys/prod-dfc",
	    "delete_protection": true,
	    "with_customer_fragment": false,
	    "last_version": 3,
	    "target_details": "postgres://admin:do-not-expose@db",
	    "target_items_assoc": [
	      {"assoc_id": "tia-1", "item_id": 4002, "item_name": "/prod/db-rotated", "item_type": "ROTATED_SECRET"}
	    ]
	  },
	  {
	    "target_id": 3002,
	    "target_name": "/targets/prod-db-link",
	    "target_type": "linked",
	    "parent_target_name": "targets/prod-db"
	  }
	]}`,

	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/ListItemsInPathOutput.md
	// and Item.md, ItemGeneralInfo.md, RotatedSecretDetailsInfo.md
	"list-items": `{"items": [
	  {
	    "item_id": 4001,
	    "item_name": "/keys/prod-dfc",
	    "item_type": "AES256GCM",
	    "item_state": "Enabled",
	    "is_enabled": true,
	    "delete_protection": true
	  },
	  {
	    "item_id": 4002,
	    "display_id": "abcd-1234",
	    "item_name": "/prod/db-rotated",
	    "item_type": "ROTATED_SECRET",
	    "item_sub_type": "postgres",
	    "item_metadata": "rotated db password",
	    "item_tags": ["prod", "db"],
	    "item_state": "Enabled",
	    "is_enabled": true,
	    "delete_protection": false,
	    "protection_key_name": "/keys/prod-dfc",
	    "protection_key_type": "dfc",
	    "auto_rotate": true,
	    "rotation_interval": 30,
	    "last_rotation_date": "2025-05-01T00:00:00Z",
	    "next_rotation_date": "2025-05-31T00:00:00Z",
	    "deletion_date": "0001-01-01T00:00:00Z",
	    "last_version": 5,
	    "public_value": "do-not-expose",
	    "item_targets_assoc": [{"assoc_id": "tia-1", "target_id": 3001, "target_name": "/targets/prod-db", "target_type": "db"}],
	    "gateway_details": [{"cluster_id": 7, "cluster_name": "acme-gw"}],
	    "item_general_info": {"rotated_secret_details": {"rotator_type": "target", "rotator_status": "RotationSucceeded", "rotation_hour": 2}}
	  }
	]}`,

	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/GatewaysListResponse.md
	// and GwClusterIdentity.md
	"list-gateways": `{"clusters": [
	  {
	    "id": 7,
	    "cluster_name": "acme-gw",
	    "display_name": "Acme Gateway",
	    "cluster_url": "https://gw.example.com:8000",
	    "status": "Running",
	    "allowed_access_ids": ["p-apikey02", "p-unknown"],
	    "customer_fragment_ids": ["cf-1"],
	    "default_protection_key_id": 4001,
	    "default_secret_location": "/gw",
	    "is_kerberos_auth_enabled": false,
	    "is_ldap_auth_enabled": true
	  }
	]}`,

	// Synthetic: from https://github.com/akeylesslabs/akeyless-go/blob/master/docs/GetAccountSettingsCommandOutput.md
	// and AccountGeneralSettings.md, AccountObjectVersionSettingsOutput.md, SystemAccessCredsSettings.md
	"get-account-settings": `{
	  "account_id": "acc-test0001",
	  "company_name": "Acme",
	  "email": "owner@example.com",
	  "general_settings": {
	    "account_default_key_item_id": 4001,
	    "account_default_key_name": "/keys/prod-dfc",
	    "lock_default_key": true,
	    "protect_items_by_default": true,
	    "require_auth_method_owner": false,
	    "allowed_clients_ips": {"cidr_whitelist": "203.0.113.0/24", "lock": true},
	    "allowed_client_types": {"client_types": ["cli", "ui"], "lock": false},
	    "dynamic_secret_max_ttl": {"enable": true, "max_ttl_by_minutes": 120},
	    "rotation_secret_max_interval": {"enable": false},
	    "password_policy": {"password_length": 24, "use_numbers": true, "use_special_characters": false},
	    "sharing_policy": {"enable": false, "allowed_email_domains": ["example.com"]},
	    "item_usage_event": {"enable": true, "interval_by_days": 90},
	    "data_protection_section": {"enable_classic_key_protection": true}
	  },
	  "object_version_settings": {"default-versioning": true, "force_new_versions": false},
	  "system_access_creds_settings": {"jwt_ttl_default": 60, "jwt_ttl_minimum": 1, "jwt_ttl_maximum": 1440}
	}`,
}

// newTestRuntime starts a fake Akeyless API and returns a runtime connected
// to it. overrides replace the answer of a command; an answer starting with
// a three-digit status and a space is sent with that status.
func newTestRuntime(t *testing.T, overrides map[string]string) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		command := strings.TrimPrefix(r.URL.Path, "/")
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if command != "auth" && req["token"] != "t-test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error": "unauthorized"}`))
			return
		}
		answer, ok := overrides[command]
		if !ok {
			answer, ok = fakeAPI[command]
		}
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if len(answer) > 4 && answer[3] == ' ' && answer[0] >= '1' && answer[0] <= '5' {
			var status int
			for _, c := range answer[:3] {
				status = status*10 + int(c-'0')
			}
			w.WriteHeader(status)
			answer = answer[4:]
		}
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Type: "akeyless",
		Options: map[string]string{
			connection.OPTION_ACCESS_ID:   "p-apikey02",
			connection.OPTION_GATEWAY_URL: srv.URL,
		},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "test-access-key")},
	}
	asset := &inventory.Asset{Connections: []*inventory.Config{conf}}
	conn, err := connection.NewAkeylessConnection(1, asset, conf)
	require.NoError(t, err)
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

func newRoot(t *testing.T, runtime *plugin.Runtime) *mqlAkeyless {
	t.Helper()
	res, err := CreateResource(runtime, "akeyless", map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlAkeyless)
}

func TestAccountSettings(t *testing.T) {
	root := newRoot(t, newTestRuntime(t, nil))
	s := root.GetSettings()
	require.NoError(t, s.Error)
	settings := s.Data

	assert.Equal(t, "acc-test0001", settings.Id.Data)
	assert.Equal(t, "Acme", settings.CompanyName.Data)
	assert.True(t, settings.DefaultProtectionKeyLocked.Data)
	assert.True(t, settings.ItemsProtectedByDefault.Data)
	assert.False(t, settings.AuthMethodOwnerRequired.Data)
	assert.Equal(t, []any{"203.0.113.0/24"}, settings.AllowedClientIps.Data)
	assert.True(t, settings.AllowedClientIpsLocked.Data)
	assert.Equal(t, []any{"cli", "ui"}, settings.AllowedClientTypes.Data)
	assert.Equal(t, int64(60), settings.JwtTtlDefaultMinutes.Data)
	assert.Equal(t, int64(1440), settings.JwtTtlMaximumMinutes.Data)
	assert.True(t, settings.DynamicSecretMaxTtlEnabled.Data)
	assert.Equal(t, int64(120), settings.DynamicSecretMaxTtlMinutes.Data)
	assert.False(t, settings.RotationMaxIntervalEnabled.Data)
	assert.Equal(t, int64(24), settings.PasswordLength.Data)
	assert.True(t, settings.PasswordNumbersEnabled.Data)
	assert.False(t, settings.PasswordSpecialCharactersEnabled.Data)
	// Synthetic: password flags the answer leaves out are null, not false.
	assert.True(t, settings.PasswordCapitalLettersEnabled.State&plugin.StateIsNull != 0, "absent password flag must be null")
	assert.Equal(t, []any{"example.com"}, settings.SharingAllowedEmailDomains.Data)
	assert.Equal(t, int64(90), settings.ItemUsageEventIntervalDays.Data)
	assert.True(t, settings.ClassicKeyProtectionEnabled.Data)
	assert.True(t, settings.DefaultVersioning.Data)
	assert.False(t, settings.ForceNewVersions.Data)

	// Synthetic: settings the answer leaves out are null, not false or 0.
	assert.True(t, settings.AllowedGatewayIpsLocked.State&plugin.StateIsNull != 0, "absent gateway IP settings must be null")
	assert.Equal(t, []any{}, settings.AllowedGatewayIps.Data)
	assert.True(t, settings.ItemLockingEnabled.State&plugin.StateIsNull != 0, "absent item locking must be null")
	assert.True(t, settings.RotationMaxIntervalDays.State&plugin.StateIsNull != 0, "absent interval must be null")

	key := settings.GetDefaultProtectionKey()
	require.NoError(t, key.Error)
	require.NotNil(t, key.Data)
	assert.Equal(t, "/keys/prod-dfc", key.Data.Name.Data)
}

func TestAccountSettingsForbidden(t *testing.T) {
	// Synthetic: an auth method without admin access is refused the settings.
	root := newRoot(t, newTestRuntime(t, map[string]string{
		"get-account-settings": `403 {"error": "permission denied"}`,
	}))
	s := root.GetSettings()
	require.Error(t, s.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(s.Error))
}

func TestAuthFailure(t *testing.T) {
	// Synthetic: a wrong access key is answered 401 by /auth.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error": "access key is invalid"}`))
	}))
	defer srv.Close()
	conf := &inventory.Config{
		Type:        "akeyless",
		Options:     map[string]string{connection.OPTION_ACCESS_ID: "p-x", connection.OPTION_GATEWAY_URL: srv.URL},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "wrong")},
	}
	_, err := connection.NewAkeylessConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
	assert.Contains(t, err.Error(), "access key is invalid")
}

func TestNonZeroTime(t *testing.T) {
	// Synthetic: the API sends 0001-01-01T00:00:00Z for a date never set.
	assert.Nil(t, nonZeroTime(nil))
	zero := time.Time{}
	assert.Nil(t, nonZeroTime(&zero))
	now := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	assert.Equal(t, &now, nonZeroTime(&now))
}

func TestUnixTime(t *testing.T) {
	// Synthetic: access_expires is unix seconds, and 0 means no expiry.
	assert.Nil(t, unixTime(nil))
	var never int64
	assert.Nil(t, unixTime(&never))
	v := int64(1767225600)
	got := unixTime(&v)
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), *got)
}
