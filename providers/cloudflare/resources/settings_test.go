// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// settingsWithOriginTls returns the zone's settings resource with the bulk
// settings endpoint stubbed and the two per-setting origin TLS endpoints
// answering with the given status and body.
func settingsWithOriginTls(t *testing.T, path string, status int, body string) *mqlCloudflareZoneSettings {
	t.Helper()
	env := setupTestEnv(t)
	zone := createTestZone(t, env)
	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/settings", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, `{"success":true,"result":[{"id":"ssl","value":"full"}]}`)
	})
	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/settings/%s", testZoneID, path), func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		fmt.Fprint(w, body)
	})
	s, err := zone.settings()
	require.NoError(t, err)
	require.NotNil(t, s)
	return s
}

func TestOriginTlsComplianceModes(t *testing.T) {
	nullState := plugin.StateIsSet | plugin.StateIsNull
	for _, tc := range []struct {
		name     string
		status   int
		body     string
		want     []any
		wantNull bool
		wantErr  bool
	}{
		// Measured: Free-plan zone, Cloudflare API, 2026-12-09.
		{name: "no constraint", status: 200, body: `{"success":true,"errors":[],"messages":[],"result":{"editable":true,"id":"origin_tls_cmpl","value":[]}}`, want: []any{}},
		// Synthetic: both documented modes set; no live zone had them.
		{name: "pqh and fips", status: 200, body: `{"success":true,"result":{"editable":true,"id":"origin_tls_cmpl","value":["pqh","fips"]}}`, want: []any{"pqh", "fips"}},
		// Synthetic: a response without value is not reported as no constraint.
		{name: "value absent", status: 200, body: `{"success":true,"result":{"editable":true,"id":"origin_tls_cmpl"}}`, wantNull: true},
		// Synthetic: a zone without the setting.
		{name: "not found", status: 404, body: `{"success":false,"errors":[{"code":10000,"message":"Not Found"}]}`, wantNull: true},
		// Synthetic: a token without Zone Settings Read must not read as no constraint.
		{name: "forbidden", status: 403, body: `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := settingsWithOriginTls(t, "origin_tls_compliance_modes", tc.status, tc.body)
			got, err := s.originTlsComplianceModes()
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			if tc.wantNull {
				assert.Nil(t, got)
				assert.Equal(t, nullState, s.OriginTlsComplianceModes.State)
				return
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestAutoOriginTlsKexEnabled(t *testing.T) {
	nullState := plugin.StateIsSet | plugin.StateIsNull
	for _, tc := range []struct {
		name     string
		status   int
		body     string
		want     bool
		wantNull bool
		wantErr  bool
	}{
		// Measured: Free-plan zone, Cloudflare API, 2026-12-09 (no modified_on in the answer).
		{name: "disabled", status: 200, body: `{"success":true,"errors":[],"messages":[],"result":{"id":"auto_origin_tls_kex","enabled":false}}`, want: false},
		// Measured: Free-plan zone, Cloudflare API, 2026-12-09.
		{name: "enabled", status: 200, body: `{"success":true,"errors":[],"messages":[],"result":{"id":"auto_origin_tls_kex","enabled":true,"modified_on":"2026-11-04T05:10:43.563Z"}}`, want: true},
		// Synthetic: a response without enabled is not reported as off.
		{name: "enabled absent", status: 200, body: `{"success":true,"result":{"id":"auto_origin_tls_kex"}}`, wantNull: true},
		// Synthetic: a zone without the setting.
		{name: "not found", status: 404, body: `{"success":false,"errors":[{"code":10000,"message":"Not Found"}]}`, wantNull: true},
		// Synthetic: a token without Zone Settings Read must not read as off.
		{name: "forbidden", status: 403, body: `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := settingsWithOriginTls(t, "auto_origin_tls_kex", tc.status, tc.body)
			got, err := s.autoOriginTlsKexEnabled()
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			if tc.wantNull {
				assert.Equal(t, nullState, s.AutoOriginTlsKexEnabled.State)
				return
			}
			assert.Equal(t, tc.want, got)
			assert.NotEqual(t, nullState, s.AutoOriginTlsKexEnabled.State)
		})
	}
}

func TestZoneSettings(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/settings", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		jsonResponse(w, loadFixture("zone_settings"))
	})

	s, err := zone.settings()
	require.NoError(t, err)
	require.NotNil(t, s)

	// String settings extracted from the heterogeneous settings array
	assert.Equal(t, "strict", s.Ssl.Data)
	assert.Equal(t, "on", s.AlwaysUseHttps.Data)
	assert.Equal(t, "1.2", s.MinTlsVersion.Data)
	assert.Equal(t, "on", s.Tls13.Data)
	assert.Equal(t, "on", s.AutomaticHttpsRewrites.Data)
	assert.Equal(t, "high", s.SecurityLevel.Data)
	assert.Equal(t, "on", s.Waf.Data)
	assert.Equal(t, "on", s.BrowserCheck.Data)
	assert.Equal(t, "on", s.OpportunisticEncryption.Data)
	assert.Equal(t, "on", s.EmailObfuscation.Data)
	assert.Equal(t, "off", s.HotlinkProtection.Data)
	assert.Equal(t, "on", s.ServerSideExcludes.Data)

	// HSTS sub-fields extracted from the nested security_header.strict_transport_security struct
	assert.True(t, s.HstsEnabled.Data)
	assert.Equal(t, int64(15552000), s.HstsMaxAge.Data)
	assert.True(t, s.HstsIncludeSubdomains.Data)
	assert.True(t, s.HstsPreload.Data)
	assert.True(t, s.HstsNoSniff.Data)
}

func TestBotManagement(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/bot_management", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		jsonResponse(w, loadFixture("bot_management"))
	})

	result, err := zone.botManagement()
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.True(t, result.EnableJs.Data)
	assert.True(t, result.FightMode.Data)
	assert.Equal(t, "block", result.SbfmDefinitelyAutomated.Data)
	assert.Equal(t, "managed_challenge", result.SbfmLikelyAutomated.Data)
	assert.Equal(t, "allow", result.SbfmVerifiedBots.Data)
	assert.False(t, result.SbfmStaticResourceProtection.Data)
	assert.True(t, result.AutoUpdateModel.Data)
	assert.True(t, result.UsingLatestModel.Data)
	assert.Equal(t, "block", result.AiBotsProtection.Data)

	// Synthetic: values taken from the enums in Cloudflare's OpenAPI spec
	// (bot-management_ai_training, _ai_user, _ai_search, _crawler_protection),
	// each distinct so a swapped JSON tag fails.
	assert.Equal(t, "disallow", result.AiTraining.Data)
	assert.Equal(t, "only_on_ad_pages", result.AiUser.Data)
	assert.Equal(t, "disabled", result.AiSearch.Data)
	assert.Equal(t, "enabled", result.CrawlerProtection.Data)
	// Synthetic: an explicit opt-out stays false rather than null.
	assert.False(t, result.SiteInsightsSharingEnabled.IsNull())
	assert.False(t, result.SiteInsightsSharingEnabled.Data)
}

// Synthetic: a bot_management response that predates the per-behavior AI
// crawler policies. Like aiBotsProtection, an absent policy reads as null.
func TestBotManagement_aiPoliciesAbsent(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/bot_management", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":{"enable_js":true,"fight_mode":false}}`)
	})

	result, err := zone.botManagement()
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.True(t, result.EnableJs.Data)
	assert.True(t, result.AiBotsProtection.IsNull())
	assert.True(t, result.AiTraining.IsNull())
	assert.True(t, result.AiUser.IsNull())
	assert.True(t, result.AiSearch.IsNull())
	assert.True(t, result.CrawlerProtection.IsNull())
	// No stored choice reads null, not as an opt-out.
	assert.True(t, result.SiteInsightsSharingEnabled.IsNull())
}

func TestBotManagement_unavailable(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/bot_management", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		jsonResponse(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
	})

	result, err := zone.botManagement()
	require.NoError(t, err)
	assert.Nil(t, result)
}

func TestZoneSettings_alreadyFetchedExtras(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	calls := 0
	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/settings", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		calls++
		jsonResponse(w, loadFixture("zone_settings"))
	})

	s, err := zone.settings()
	require.NoError(t, err)
	require.NotNil(t, s)

	// An explicit cipher allowlist overrides the plan default set, so a weak
	// suite listed here is negotiable regardless of minTlsVersion.
	assert.Equal(t, []any{"ECDHE-ECDSA-AES128-GCM-SHA256", "AES128-SHA"}, s.Ciphers.Data)
	assert.Equal(t, "on", s.DevelopmentMode.Data)
	assert.True(t, s.NelEnabled.Data)
	assert.Equal(t, "off", s.ReplaceInsecureJs.Data)

	// These come out of the bulk settings response the resource already reads.
	assert.Equal(t, 1, calls, "the extra settings must not cost another API call")
}

// Synthetic: a settings response carrying sha1_support, and one without it;
// no live account was checked. Like the sibling on/off settings, an absent
// setting reads as an empty string.
func TestZoneSettingsSha1Support(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want string
	}{
		{name: "on", body: `[{"id":"sha1_support","value":"on"},{"id":"ssl","value":"full"}]`, want: "on"},
		{name: "absent", body: `[{"id":"ssl","value":"full"}]`, want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := setupTestEnv(t)
			zone := createTestZone(t, env)
			env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/settings", testZoneID), func(w http.ResponseWriter, r *http.Request) {
				jsonResponse(w, `{"success":true,"result":`+tc.body+`}`)
			})

			s, err := zone.settings()
			require.NoError(t, err)
			assert.Equal(t, tc.want, s.Sha1Support.Data)
		})
	}
}

func TestExtractSettingStrList(t *testing.T) {
	tests := []struct {
		name     string
		settings []zoneSetting
		want     []string
	}{
		{"absent setting", []zoneSetting{{ID: "ssl", Value: "strict"}}, nil},
		{"empty allowlist means the plan default set", []zoneSetting{{ID: "ciphers", Value: []any{}}}, []string{}},
		{"string list", []zoneSetting{{ID: "ciphers", Value: []any{"AES128-SHA", "AES256-SHA"}}}, []string{"AES128-SHA", "AES256-SHA"}},
		{"non-string entries are dropped", []zoneSetting{{ID: "ciphers", Value: []any{"AES128-SHA", 7.0}}}, []string{"AES128-SHA"}},
		{"wrong value type", []zoneSetting{{ID: "ciphers", Value: "AES128-SHA"}}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, extractSettingStrList(tc.settings, "ciphers"))
		})
	}
}

func TestExtractSettingNestedBool(t *testing.T) {
	tests := []struct {
		name     string
		settings []zoneSetting
		want     *bool
	}{
		{"absent setting stays null", []zoneSetting{{ID: "ssl", Value: "strict"}}, nil},
		{"object without the key stays null", []zoneSetting{{ID: "nel", Value: map[string]any{}}}, nil},
		{"enabled", []zoneSetting{{ID: "nel", Value: map[string]any{"enabled": true}}}, new(true)},
		{"disabled", []zoneSetting{{ID: "nel", Value: map[string]any{"enabled": false}}}, new(false)},
		{"wrong value type stays null", []zoneSetting{{ID: "nel", Value: "on"}}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := extractSettingNestedBool(tc.settings, "nel", "enabled")
			if tc.want == nil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, *tc.want, *got)
		})
	}
}
