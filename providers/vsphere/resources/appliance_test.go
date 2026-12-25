// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ssoadmintypes "github.com/vmware/govmomi/ssoadmin/types"
	"github.com/vmware/govmomi/vapi/rest"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/soap"
	"go.mondoo.com/mql/llx"
)

func TestSsoPasswordPolicyArgs(t *testing.T) {
	policy := &ssoadmintypes.AdminPasswordPolicy{
		Description:                      "default policy",
		ProhibitedPreviousPasswordsCount: 5,
		PasswordLifetimeDays:             90,
		PasswordFormat: ssoadmintypes.AdminPasswordFormat{
			LengthRestriction: ssoadmintypes.AdminPasswordFormatLengthRestriction{MinLength: 15, MaxLength: 64},
			AlphabeticRestriction: ssoadmintypes.AdminPasswordFormatAlphabeticRestriction{
				MinAlphabeticCount: 2,
				MinUppercaseCount:  1,
				MinLowercaseCount:  1,
			},
			MinNumericCount:                1,
			MinSpecialCharCount:            1,
			MaxIdenticalAdjacentCharacters: 3,
		},
	}

	args := ssoPasswordPolicyArgs(policy)
	want := map[string]any{
		"description":                      "default policy",
		"passwordLifetimeDays":             int64(90),
		"prohibitedPreviousPasswordsCount": int64(5),
		"minLength":                        int64(15),
		"maxLength":                        int64(64),
		"minAlphabeticCount":               int64(2),
		"minUppercaseCount":                int64(1),
		"minLowercaseCount":                int64(1),
		"minNumericCount":                  int64(1),
		"minSpecialCharCount":              int64(1),
		"maxIdenticalAdjacentCharacters":   int64(3),
	}
	for k, v := range want {
		require.Contains(t, args, k)
		assert.Equal(t, v, args[k].Value, k)
	}
}

func TestApplianceLocalAccountsPolicyResponse(t *testing.T) {
	var policy applianceLocalAccountsPolicyResponse
	require.NoError(t, json.Unmarshal([]byte(`{"max_days":90,"min_days":1,"warn_days":7}`), &policy))
	assert.Equal(t, applianceLocalAccountsPolicyResponse{MaxDays: 90, MinDays: 1, WarnDays: 7}, policy)

	// Every field is optional in the API.
	policy = applianceLocalAccountsPolicyResponse{}
	require.NoError(t, json.Unmarshal([]byte(`{}`), &policy))
	assert.Equal(t, applianceLocalAccountsPolicyResponse{}, policy)
}

func TestApplianceTimeSyncResponse(t *testing.T) {
	// GET /api/appliance/timesync returns a bare JSON string.
	var mode string
	require.NoError(t, json.Unmarshal([]byte(`"NTP"`), &mode))
	assert.Equal(t, "NTP", mode)
}

// Synthetic: bodies follow the examples of the vSphere Automation API reference
// (vSphere API 8.0.3.0); no live vCenter 8.0 Update 3 was available.
func TestApplianceTlsResponses(t *testing.T) {
	var global applianceTlsGlobalProfileResponse
	require.NoError(t, json.Unmarshal([]byte(`{"profile":"NIST_2024"}`), &global))
	assert.Equal(t, "NIST_2024", global.Profile)

	var profile applianceTlsParameters
	require.NoError(t, json.Unmarshal([]byte(`{
		"protocol_versions": [
			{"version": "tls1.2", "ciphers": ["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]},
			{"version": "tls1.3", "ciphers": ["TLS_AES_256_GCM_SHA384"]}
		],
		"curves": ["secp256r1", "secp384r1"],
		"fips_enforced": true
	}`), &profile))
	assert.Equal(t, applianceTlsParameters{
		ProtocolVersions: []applianceTlsProtocolVersion{
			{Version: "tls1.2", Ciphers: []string{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}},
			{Version: "tls1.3", Ciphers: []string{"TLS_AES_256_GCM_SHA384"}},
		},
		Curves: []string{"secp256r1", "secp384r1"},
	}, profile)

	var manual applianceTlsManualGlobalResponse
	require.NoError(t, json.Unmarshal([]byte(`{
		"manual_active": true,
		"spec": {
			"protocol_versions": [{"version": "tls1.3", "ciphers": ["TLS_AES_128_GCM_SHA256"]}],
			"curves": ["X25519MLKEM768"],
			"fips_enforced": false
		}
	}`), &manual))
	assert.True(t, manual.ManualActive)
	assert.Equal(t, []string{"X25519MLKEM768"}, manual.Spec.Curves)
	require.Len(t, manual.Spec.ProtocolVersions, 1)
	assert.Equal(t, "tls1.3", manual.Spec.ProtocolVersions[0].Version)
	assert.Equal(t, []string{"TLS_AES_128_GCM_SHA256"}, manual.Spec.ProtocolVersions[0].Ciphers)
}

// Synthetic: selection between manual and profile parameters; no target showed this.
func TestEffectiveApplianceTlsParameters(t *testing.T) {
	profile := applianceTlsParameters{Curves: []string{"secp384r1"}}
	spec := applianceTlsParameters{Curves: []string{"X25519MLKEM768"}}

	got := effectiveApplianceTlsParameters(applianceTlsManualGlobalResponse{ManualActive: true, Spec: spec}, profile)
	assert.Equal(t, spec, got)

	// An inactive manual spec may still carry stored values; they are not in effect.
	got = effectiveApplianceTlsParameters(applianceTlsManualGlobalResponse{ManualActive: false, Spec: spec}, profile)
	assert.Equal(t, profile, got)
}

// Synthetic: HTTP status codes a vAPI endpoint can answer with; no target showed these.
func TestClassifyRestError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/401":
			w.WriteHeader(http.StatusUnauthorized)
		case "/api/403":
			w.WriteHeader(http.StatusForbidden)
		case "/api/404":
			w.WriteHeader(http.StatusNotFound)
		default:
			_, _ = w.Write([]byte(`{"profile":"COMPATIBLE"}`))
		}
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	require.NoError(t, err)
	rc := rest.NewClient(&vim25.Client{Client: soap.NewClient(u, true)})
	ctx := context.Background()

	var out applianceTlsGlobalProfileResponse
	require.NoError(t, restGet(ctx, rc, "/api/ok", &out))
	assert.Equal(t, "COMPATIBLE", out.Profile)

	err = classifyRestError(restGet(ctx, rc, "/api/401", &out))
	assert.True(t, errors.Is(err, llx.ErrUnauthenticated))

	err = classifyRestError(restGet(ctx, rc, "/api/403", &out))
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	// 404 stays unclassified so the caller can tell a vCenter without the API apart.
	err = restGet(ctx, rc, "/api/404", &out)
	assert.True(t, rest.IsStatusError(classifyRestError(err), http.StatusNotFound))

	// A transport error is not a refusal.
	assert.False(t, errors.Is(classifyRestError(errors.New("connection refused")), llx.ErrForbidden))
	assert.Nil(t, classifyRestError(nil))
}

func TestApplianceTlsProfileToFetch(t *testing.T) {
	// Synthetic: the three combinations of the global profile and manual
	// parameters responses; no target showed an empty profile name.
	name, err := applianceTlsProfileToFetch(applianceTlsGlobalProfileResponse{Profile: "NIST_2024"}, applianceTlsManualGlobalResponse{})
	require.NoError(t, err)
	assert.Equal(t, "NIST_2024", name)

	name, err = applianceTlsProfileToFetch(applianceTlsGlobalProfileResponse{Profile: "NIST_2024"}, applianceTlsManualGlobalResponse{ManualActive: true})
	require.NoError(t, err)
	assert.Equal(t, "", name)

	_, err = applianceTlsProfileToFetch(applianceTlsGlobalProfileResponse{}, applianceTlsManualGlobalResponse{})
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrMalformedData))
}

// Synthetic: the documented body of the backup schedules endpoint; no vCenter
// was asked.
func TestApplianceBackupScheduleArgs(t *testing.T) {
	var schedules map[string]applianceBackupSchedule
	require.NoError(t, json.Unmarshal([]byte(`{
		"default": {"parts": ["seat"], "location": "sftp://192.0.2.10/backup", "location_user": "backup", "enable": false,
			"recurrence_info": {"minute": 59, "hour": 0, "days": ["MONDAY", "FRIDAY"]}},
		"bare": {"enable": true}
	}`), &schedules))

	args := applianceBackupScheduleArgs("default", schedules["default"])
	assert.Equal(t, false, args["enabled"].Value)
	assert.Equal(t, []any{"MONDAY", "FRIDAY"}, args["days"].Value)
	assert.Equal(t, int64(0), args["hour"].Value, "midnight is a value")
	assert.Equal(t, int64(59), args["minute"].Value)
	assert.Len(t, args, 6, "no location and no user")

	args = applianceBackupScheduleArgs("bare", schedules["bare"])
	assert.Equal(t, true, args["enabled"].Value)
	for _, field := range []string{"days", "hour", "minute"} {
		assert.Nil(t, args[field].Value, field)
	}
}
