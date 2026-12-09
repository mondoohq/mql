// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: response bodies follow the documented shape of
// GET zones/{zone_id}/hostnames/settings/{setting_id}; no live zone with
// per-hostname TLS settings was checked.
func TestMergeHostnameTLSSettings(t *testing.T) {
	rec := func(host, value string) hostnameTLSSettingRecord {
		return hostnameTLSSettingRecord{Hostname: host, Value: []byte(value)}
	}

	t.Run("merges settings per hostname", func(t *testing.T) {
		out := mergeHostnameTLSSettings(map[string][]hostnameTLSSettingRecord{
			hostnameTLSSettingMinTLSVersion: {rec("b.example.com", `"1.0"`), rec("a.example.com", `"1.3"`)},
			hostnameTLSSettingCiphers:       {rec("b.example.com", `["ECDHE-RSA-AES128-SHA","AES128-SHA"]`)},
			hostnameTLSSettingHTTP2:         {rec("c.example.com", `"off"`)},
		})
		require.Len(t, out, 3)

		assert.Equal(t, "a.example.com", out[0].hostname, "sorted by hostname")
		require.NotNil(t, out[0].minTLSVersion)
		assert.Equal(t, "1.3", *out[0].minTLSVersion)
		assert.Nil(t, out[0].ciphers, "a setting the hostname does not override stays nil")
		assert.Nil(t, out[0].http2)

		assert.Equal(t, "b.example.com", out[1].hostname)
		require.NotNil(t, out[1].minTLSVersion)
		assert.Equal(t, "1.0", *out[1].minTLSVersion)
		assert.Equal(t, []string{"ECDHE-RSA-AES128-SHA", "AES128-SHA"}, out[1].ciphers)

		assert.Equal(t, "c.example.com", out[2].hostname)
		assert.Nil(t, out[2].minTLSVersion)
		require.NotNil(t, out[2].http2)
		assert.Equal(t, "off", *out[2].http2)
	})

	t.Run("an empty cipher list is kept, not read as absent", func(t *testing.T) {
		out := mergeHostnameTLSSettings(map[string][]hostnameTLSSettingRecord{
			hostnameTLSSettingCiphers: {rec("a.example.com", `[]`)},
		})
		require.Len(t, out, 1)
		assert.NotNil(t, out[0].ciphers)
		assert.Empty(t, out[0].ciphers)
	})

	t.Run("null, mistyped and hostless records are skipped", func(t *testing.T) {
		out := mergeHostnameTLSSettings(map[string][]hostnameTLSSettingRecord{
			hostnameTLSSettingMinTLSVersion: {rec("a.example.com", `null`), rec("", `"1.0"`)},
			hostnameTLSSettingCiphers:       {rec("a.example.com", `"AES128-SHA"`)},
			hostnameTLSSettingHTTP2:         {rec("a.example.com", `["on"]`)},
		})
		assert.Empty(t, out)
	})
}

func TestHostnameTlsSettingsArgs(t *testing.T) {
	// Synthetic: a hostname overriding only the minimum TLS version.
	v := "1.2"
	args := (&hostnameTLSOverrides{hostname: "a.example.com", minTLSVersion: &v}).args(testZoneID)
	assert.Equal(t, "cloudflare.zone.hostnameTlsSetting/"+testZoneID+"/a.example.com", args["__id"].Value)
	assert.Equal(t, "1.2", args["minTlsVersion"].Value)
	assert.Nil(t, args["ciphers"].Value)
	assert.Nil(t, args["http2"].Value)
}

func TestZoneHostnameTlsSettings(t *testing.T) {
	// Synthetic: min_tls_version spans two pages, which the SDK's single-page
	// list would truncate; no live zone was checked.
	t.Run("walks every page of every setting", func(t *testing.T) {
		env := setupTestEnv(t)
		zone := createTestZone(t, env)
		base := fmt.Sprintf("/zones/%s/hostnames/settings/", testZoneID)

		env.Mux.HandleFunc(base+"min_tls_version", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("page") == "2" {
				jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":[
					{"hostname":"old.example.com","status":"active","value":"1.0"}],
					"result_info":{"page":2,"per_page":1,"total_pages":2}}`)
				return
			}
			jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":[
				{"hostname":"api.example.com","status":"active","value":"1.3"}],
				"result_info":{"page":1,"per_page":1,"total_pages":2}}`)
		})
		env.Mux.HandleFunc(base+"ciphers", func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":[
				{"hostname":"old.example.com","status":"active","value":["AES128-SHA"]}],
				"result_info":{"page":1,"total_pages":1}}`)
		})
		env.Mux.HandleFunc(base+"http2", func(w http.ResponseWriter, r *http.Request) {
			jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":[],"result_info":{"page":1,"total_pages":0}}`)
		})

		result, err := zone.hostnameTlsSettings()
		require.NoError(t, err)
		require.Len(t, result, 2)

		api := result[0].(*mqlCloudflareZoneHostnameTlsSetting)
		assert.Equal(t, "api.example.com", api.Hostname.Data)
		assert.Equal(t, "1.3", api.MinTlsVersion.Data)
		assert.True(t, api.Ciphers.IsNull())
		assert.True(t, api.Http2.IsNull())

		old := result[1].(*mqlCloudflareZoneHostnameTlsSetting)
		assert.Equal(t, "old.example.com", old.Hostname.Data)
		assert.Equal(t, "1.0", old.MinTlsVersion.Data)
		assert.Equal(t, []any{"AES128-SHA"}, old.Ciphers.Data)
	})

	// Synthetic: a zone whose plan lacks the feature answers 403 with the
	// generic code.
	t.Run("plan-gated zone reads empty", func(t *testing.T) {
		env := setupTestEnv(t)
		zone := createTestZone(t, env)
		env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/hostnames/settings/", testZoneID), func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"not entitled"}],"messages":[],"result":null}`)
		})

		result, err := zone.hostnameTlsSettings()
		require.NoError(t, err)
		assert.Empty(t, result)
	})

	// Synthetic: a token lacking the permission outright must surface, not
	// read as a zone without overrides.
	t.Run("credential failure surfaces", func(t *testing.T) {
		env := setupTestEnv(t)
		zone := createTestZone(t, env)
		env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/hostnames/settings/", testZoneID), func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":10002,"message":"Authorization Failure"}],"messages":[],"result":null}`)
		})

		_, err := zone.hostnameTlsSettings()
		require.Error(t, err)
	})
}
