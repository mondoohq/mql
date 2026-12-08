// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// fakeWifiMenus serves profile menus to resolveWifiSettings and counts reads.
type fakeWifiMenus struct {
	rows  map[string][]map[string]string
	errs  map[string]error
	reads map[string]int
}

func (f *fakeWifiMenus) print(menu string) ([]map[string]string, error) {
	if f.reads == nil {
		f.reads = map[string]int{}
	}
	f.reads[menu]++
	if err := f.errs[menu]; err != nil {
		return nil, err
	}
	return f.rows[menu], nil
}

// All cases are synthetic: CHR has no radio and no RouterOS device with the
// wifi package was available, so no row here was captured from hardware. Keys
// follow the property names and the dotted form of the RouterOS WiFi manual.
func TestResolveWifiSettings(t *testing.T) {
	profiles := map[string][]map[string]string{
		wifiConfigurationMenu: {
			{"name": "home-conf", "mode": "ap", "ssid": "home", "security": "home-sec"},
			{"name": "inline-conf", "ssid": "inline", "security.authentication-types": "wpa3-psk", "security": "home-sec"},
			{"name": "bare-conf", "ssid": "bare"},
			{"name": "station-conf", "mode": "station-bridge"},
		},
		wifiSecurityMenu: {
			{"name": "home-sec", "authentication-types": "wpa2-psk,wpa3-psk"},
			{"name": "eap-sec", "authentication-types": "wpa2-eap"},
			{"name": "psk-only", "passphrase": "secret123"},
			{"name": "eap-creds", "eap-username": "u", "eap-password": "p"},
		},
	}

	for _, tc := range []struct {
		name      string
		row       map[string]string
		wantSSID  string
		wantMode  string
		wantAuth  []any
		wantReads []string
	}{
		{
			// Synthetic: values set directly on the interface; also the shape
			// print returns if it reports inherited values. No profile read.
			name: "set on the interface",
			row: map[string]string{
				"name": "wifi1", "configuration.mode": "station", "configuration.ssid": "direct",
				"security.authentication-types": "wpa3-psk",
			},
			wantSSID: "direct", wantMode: "station", wantAuth: []any{"wpa3-psk"},
		},
		{
			// Synthetic: the issue's capture scenario, everything from a
			// configuration profile and the security profile it references.
			name:     "inherited from configuration and its security profile",
			row:      map[string]string{"name": "wifi1", "configuration": "home-conf"},
			wantSSID: "home", wantMode: "ap", wantAuth: []any{"wpa2-psk", "wpa3-psk"},
			wantReads: []string{wifiConfigurationMenu, wifiSecurityMenu},
		},
		{
			// Synthetic: interface values win over the configuration profile.
			name: "interface overrides configuration profile",
			row: map[string]string{
				"name": "wifi1", "configuration": "home-conf", "configuration.ssid": "guest",
				"security.authentication-types": "owe",
			},
			wantSSID: "guest", wantMode: "ap", wantAuth: []any{"owe"},
			wantReads: []string{wifiConfigurationMenu, wifiSecurityMenu},
		},
		{
			// Synthetic: a security profile on the interface (step 2) wins over
			// the one on its configuration profile (step 4).
			name:     "security profile on the interface",
			row:      map[string]string{"name": "wifi1", "configuration": "home-conf", "security": "eap-sec"},
			wantSSID: "home", wantMode: "ap", wantAuth: []any{"wpa2-eap"},
			wantReads: []string{wifiConfigurationMenu, wifiSecurityMenu},
		},
		{
			// Synthetic: an inline security value on the configuration profile
			// (step 3) wins over the security profile it references (step 4).
			name:     "inline security on configuration profile",
			row:      map[string]string{"name": "wifi1", "configuration": "inline-conf"},
			wantSSID: "inline", wantMode: "ap", wantAuth: []any{"wpa3-psk"},
			wantReads: []string{wifiConfigurationMenu, wifiSecurityMenu},
		},
		{
			// Synthetic: nothing set anywhere; documented defaults, mode ap and
			// an empty list (open network).
			name:     "defaults with nothing set",
			row:      map[string]string{"name": "wifi1"},
			wantSSID: "", wantMode: "ap", wantAuth: []any{},
		},
		{
			// Synthetic: an empty mode on the row is not a setting; the
			// configuration profile's mode still applies.
			name:     "empty interface mode falls through",
			row:      map[string]string{"name": "wifi1", "configuration": "station-conf", "configuration.mode": ""},
			wantSSID: "", wantMode: "station-bridge", wantAuth: []any{},
			wantReads: []string{wifiConfigurationMenu},
		},
		{
			// Synthetic: no authentication-types anywhere, a passphrase on an AP
			// adds wpa2-psk to the default list.
			name:     "passphrase on an access point",
			row:      map[string]string{"name": "wifi1", "configuration": "bare-conf", "security": "psk-only"},
			wantSSID: "bare", wantMode: "ap", wantAuth: []any{"wpa2-psk"},
			wantReads: []string{wifiConfigurationMenu, wifiSecurityMenu},
		},
		{
			// Synthetic: on a station a passphrase adds wpa-psk and wpa2-psk.
			name:     "passphrase on a station",
			row:      map[string]string{"name": "wifi1", "configuration": "station-conf", "security.passphrase": "secret123"},
			wantSSID: "", wantMode: "station-bridge", wantAuth: []any{"wpa-psk", "wpa2-psk"},
			wantReads: []string{wifiConfigurationMenu},
		},
		{
			// Synthetic: EAP username and password add wpa-eap and wpa2-eap.
			name:     "eap credentials",
			row:      map[string]string{"name": "wifi1", "security": "eap-creds"},
			wantSSID: "", wantMode: "ap", wantAuth: []any{"wpa-eap", "wpa2-eap"},
			wantReads: []string{wifiSecurityMenu},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			menus := &fakeWifiMenus{rows: profiles}
			got, err := resolveWifiSettings(tc.row, menus.print)
			require.NoError(t, err)
			assert.Equal(t, tc.wantSSID, got.ssid)
			assert.Equal(t, tc.wantMode, got.mode)
			assert.Equal(t, tc.wantAuth, got.authenticationTypes)

			wantReads := map[string]int{}
			for _, m := range tc.wantReads {
				wantReads[m] = 1
			}
			if len(wantReads) == 0 {
				assert.Empty(t, menus.reads)
			} else {
				assert.Equal(t, wantReads, menus.reads)
			}
		})
	}
}

// Synthetic, no hardware available: a referenced profile that is not in its
// menu cannot be resolved, so the answer is an error, not the defaults.
func TestResolveWifiSettingsMissingProfile(t *testing.T) {
	menus := &fakeWifiMenus{rows: map[string][]map[string]string{
		wifiConfigurationMenu: {{"name": "home-conf", "security": "gone-sec"}},
		wifiSecurityMenu:      {{"name": "other-sec", "authentication-types": "wpa2-psk"}},
	}}

	_, err := resolveWifiSettings(map[string]string{"name": "wifi1", "configuration": "missing-conf"}, menus.print)
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrNotFound)
	assert.Contains(t, err.Error(), "missing-conf")

	_, err = resolveWifiSettings(map[string]string{"name": "wifi1", "configuration": "home-conf"}, menus.print)
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrNotFound)
	assert.Contains(t, err.Error(), "gone-sec")
}

// Synthetic, no hardware available: a profile menu that cannot be read is
// an error carrying the device's error, not the defaults.
func TestResolveWifiSettingsUnreadableProfiles(t *testing.T) {
	denied := errors.New("not enough permissions")
	menus := &fakeWifiMenus{errs: map[string]error{wifiSecurityMenu: denied}}

	_, err := resolveWifiSettings(map[string]string{"name": "wifi1", "security": "home-sec"}, menus.print)
	require.Error(t, err)
	assert.ErrorIs(t, err, denied)
}
