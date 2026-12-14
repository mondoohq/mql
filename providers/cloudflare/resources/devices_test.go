// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDevices(t *testing.T) {
	env := setupTestEnv(t)
	one := createTestOne(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/devices", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		jsonResponse(w, loadFixture("devices"))
	})

	result, err := one.devices()
	require.NoError(t, err)
	require.Len(t, result, 1)

	device := result[0].(*mqlCloudflareOneDevice)
	assert.Equal(t, "device-001", device.Id.Data)
	assert.Equal(t, "John's MacBook", device.Name.Data)
	assert.Equal(t, "desktop", device.DeviceType.Data)
	assert.Equal(t, "MacBookPro18,1", device.Model.Data)
	assert.Equal(t, "Apple", device.Manufacturer.Data)
	assert.Equal(t, "C02X12345", device.SerialNumber.Data)
	assert.Equal(t, "14.3.1", device.OsVersion.Data)
	assert.Equal(t, "macOS", device.OsDistroName.Data)
	assert.False(t, device.Deleted.Data)
	assert.False(t, device.LastSeen.Data.IsZero())
	assert.False(t, device.Created.Data.IsZero())
	assert.False(t, device.Updated.Data.IsZero())
}

func TestDevicePostureRules(t *testing.T) {
	env := setupTestEnv(t)
	one := createTestOne(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/devices/posture", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		jsonResponse(w, loadFixture("device_posture_rules"))
	})

	result, err := one.devicePostureRules()
	require.NoError(t, err)
	require.Len(t, result, 1)

	rule := result[0].(*mqlCloudflareOneDevicePostureRule)
	assert.Equal(t, "posture-001", rule.Id.Data)
	assert.Equal(t, "Require Disk Encryption", rule.Name.Data)
	assert.Equal(t, "disk_encryption", rule.Type.Data)
	assert.Equal(t, "1h", rule.Schedule.Data)
}

// Synthetic: a disabled file check limited to two platforms, and a rule that
// reports neither enabled, input nor match; no live account was checked.
func TestDevicePostureRuleInputAndPlatforms(t *testing.T) {
	env := setupTestEnv(t)
	one := createTestOne(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/devices/posture", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, `{"success":true,"result":[
			{"id":"p-file","name":"Agent present","type":"file","enabled":false,
			 "input":{"path":"/opt/agent/bin/agent","exists":true,"sha256":"abc123"},
			 "match":[{"platform":"linux"},{"platform":"mac"}]},
			{"id":"p-bare","name":"Bare","type":"firewall"}
		]}`)
	})

	result, err := one.devicePostureRules()
	require.NoError(t, err)
	require.Len(t, result, 2)

	file := result[0].(*mqlCloudflareOneDevicePostureRule)
	assert.False(t, file.Enabled.IsNull())
	assert.False(t, file.Enabled.Data)
	assert.Equal(t, map[string]any{"path": "/opt/agent/bin/agent", "exists": true, "sha256": "abc123"}, file.Input.Data)
	assert.Equal(t, []any{"linux", "mac"}, file.Platforms.Data)

	bare := result[1].(*mqlCloudflareOneDevicePostureRule)
	assert.True(t, bare.Enabled.IsNull())
	assert.True(t, bare.Input.IsNull())
	assert.True(t, bare.Platforms.IsNull())
}

func TestDevicePostureIntegrations(t *testing.T) {
	env := setupTestEnv(t)
	one := createTestOne(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/devices/posture/integration", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		jsonResponse(w, loadFixture("device_posture_integrations"))
	})

	result, err := one.devicePostureIntegrations()
	require.NoError(t, err)
	require.Len(t, result, 1)

	integ := result[0].(*mqlCloudflareOneDevicePostureIntegration)
	assert.Equal(t, "integ-001", integ.Id.Data)
	assert.Equal(t, "CrowdStrike Integration", integ.Name.Data)
	assert.Equal(t, "crowdstrike_s2s", integ.Type.Data)
	assert.Equal(t, "10m", integ.Interval.Data)
}

// TestDevicesPagination asserts the new paginateRaw helper walks every page
// for the Teams Devices endpoint (previously single-page only).
func TestDevicesPagination(t *testing.T) {
	env := setupTestEnv(t)
	one := createTestOne(t, env)

	const totalPages = 4
	var calls atomic.Int32

	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/devices", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page == 0 {
			page = 1
		}
		body := fmt.Sprintf(`{
			"success": true, "errors": [], "messages": [],
			"result": [{"id": "device-p%d", "name": "Device P%d", "device_type": "desktop", "model": "", "manufacturer": "", "serial_number": "", "mac_address": "", "ip": "", "os_version": "", "os_distro_name": "", "os_distro_revision": "", "version": "", "deleted": false, "created": "2024-01-01T00:00:00Z", "updated": "2024-01-01T00:00:00Z", "last_seen": "2024-01-01T00:00:00Z", "revoked_at": ""}],
			"result_info": {"page": %d, "per_page": 1, "total_pages": %d, "count": 1, "total_count": %d}
		}`, page, page, page, totalPages, totalPages)
		jsonResponse(w, body)
	})

	result, err := one.devices()
	require.NoError(t, err)
	require.Len(t, result, totalPages)
	require.Equal(t, int32(totalPages), calls.Load())

	ids := make([]string, len(result))
	for i, r := range result {
		ids[i] = r.(*mqlCloudflareOneDevice).Id.Data
	}
	assert.Equal(t, []string{"device-p1", "device-p2", "device-p3", "device-p4"}, ids)
}

// Synthetic: a default profile that locks the WARP switch and a custom
// profile that lets users leave and adds split tunnel entries; no target
// showed this. Field names follow cloudflare-go's SettingsPolicy tags.
func TestDeviceSettingsProfiles(t *testing.T) {
	env := setupTestEnv(t)
	one := createTestOne(t, env)
	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/devices/policy", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":{
			"default":true,"enabled":true,"name":"Default","switch_locked":true,"allowed_to_leave":false,
			"allow_mode_switch":false,"allow_updates":true,"auto_connect":0,"captive_portal":180,
			"disable_auto_fallback":false,"tunnel_protocol":"masque","exclude_office_ips":false,
			"lan_allow_minutes":30,"lan_allow_subnet_size":24,"uninstall_protection":true,
			"service_mode_v2":{"mode":"warp"},
			"exclude":[{"address":"10.0.0.0/8","description":"RFC1918"},{"host":"example.internal"}]}}`)
	})
	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/devices/policies", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":[
			{"policy_id":"pol-1","name":"Contractors","default":false,"enabled":true,"precedence":100,
			 "match":"identity.email matches \"@contractor.example\"","switch_locked":false,"allowed_to_leave":true,
			 "support_url":"https://help.example.com","include":[{"address":"192.0.2.0/24"}]}
		]}`)
	})

	result, err := one.deviceSettingsProfiles()
	require.NoError(t, err)
	require.Len(t, result, 2)

	def := result[0].(*mqlCloudflareOneDeviceSettingsProfile)
	assert.True(t, def.IsDefault.Data)
	assert.True(t, def.Id.IsNull())
	assert.True(t, def.Precedence.IsNull())
	assert.True(t, def.Match.IsNull())
	assert.Equal(t, "Default", def.Name.Data)
	assert.True(t, def.SwitchLocked.Data)
	assert.False(t, def.AllowedToLeave.IsNull())
	assert.False(t, def.AllowedToLeave.Data)
	assert.True(t, def.AllowUpdates.Data)
	assert.Equal(t, int64(0), def.AutoConnect.Data)
	assert.False(t, def.AutoConnect.IsNull())
	assert.Equal(t, int64(180), def.CaptivePortal.Data)
	assert.Equal(t, "masque", def.TunnelProtocol.Data)
	assert.Equal(t, int64(30), def.LanAllowMinutes.Data)
	assert.Equal(t, int64(24), def.LanAllowSubnetSize.Data)
	assert.True(t, def.UninstallProtection.Data)
	assert.Equal(t, "warp", def.ServiceMode.Data)
	assert.Equal(t, []any{
		map[string]any{"address": "10.0.0.0/8", "description": "RFC1918"},
		map[string]any{"host": "example.internal"},
	}, def.Exclude.Data)
	assert.True(t, def.Include.IsNull())
	assert.True(t, def.SupportUrl.IsNull())

	custom := result[1].(*mqlCloudflareOneDeviceSettingsProfile)
	assert.False(t, custom.IsDefault.Data)
	assert.Equal(t, "pol-1", custom.Id.Data)
	assert.Equal(t, int64(100), custom.Precedence.Data)
	assert.Equal(t, `identity.email matches "@contractor.example"`, custom.Match.Data)
	assert.True(t, custom.AllowedToLeave.Data)
	assert.Equal(t, "https://help.example.com", custom.SupportUrl.Data)
	assert.Equal(t, []any{map[string]any{"address": "192.0.2.0/24"}}, custom.Include.Data)
	// Settings the custom profile omits read null, not false or zero.
	assert.True(t, custom.AllowUpdates.IsNull())
	assert.True(t, custom.AutoConnect.IsNull())
	assert.True(t, custom.ServiceMode.IsNull())
	assert.NotEqual(t, def.MqlID(), custom.MqlID())
}

// Observed: the custom profile list also returns the default profile, with
// `default: true` and the same policy_id as /devices/policy. It must be listed
// once, as the default.
func TestDeviceSettingsProfilesSkipsDefaultInCustomList(t *testing.T) {
	env := setupTestEnv(t)
	one := createTestOne(t, env)
	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/devices/policy", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":{
			"policy_id":"pol-default","default":true,"enabled":true,"switch_locked":false}}`)
	})
	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/devices/policies", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":[
			{"policy_id":"pol-default","default":true,"enabled":true,"switch_locked":false},
			{"policy_id":"pol-1","name":"Contractors","default":false,"enabled":true,"precedence":100}
		]}`)
	})

	result, err := one.deviceSettingsProfiles()
	require.NoError(t, err)
	require.Len(t, result, 2)
	assert.True(t, result[0].(*mqlCloudflareOneDeviceSettingsProfile).IsDefault.Data)
	custom := result[1].(*mqlCloudflareOneDeviceSettingsProfile)
	assert.False(t, custom.IsDefault.Data)
	assert.Equal(t, "pol-1", custom.Id.Data)
}

func TestDeviceSettingsProfilesWithoutZeroTrustIsEmpty(t *testing.T) {
	env := setupTestEnv(t)
	one := createTestOne(t, env)
	// Synthetic: an account without Zero Trust answers 403 with the generic code.
	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/devices/policy", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		jsonResponse(w, `{"success":false,"errors":[{"code":10000,"message":"Zero Trust is not enabled"}]}`)
	})

	result, err := one.deviceSettingsProfiles()
	require.NoError(t, err)
	assert.Empty(t, result)
}
