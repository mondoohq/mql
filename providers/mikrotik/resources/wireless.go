// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// --- WiFi interface (RouterOS 7 /interface/wifi) ---

type mqlMikrotikInterfaceWifiInternal struct {
	cacheMasterInterface string
	cacheRow             map[string]string

	settingsLock    sync.Mutex
	settingsFetched bool
	settings        wifiSettings
	settingsErr     error
}

func newMikrotikWifiInterface(runtime *plugin.Runtime, row map[string]string) (plugin.Resource, error) {
	// the wifi subsystem reports nested attributes with dotted keys, e.g.
	// configuration.ssid, channel.band, security.authentication-types
	res, err := CreateResource(runtime, "mikrotik.interface.wifi", map[string]*llx.RawData{
		"__id":             llx.StringData("mikrotik.interface.wifi/" + row["name"]),
		"name":             llx.StringData(row["name"]),
		"defaultName":      llx.StringData(row["default-name"]),
		"macAddress":       llx.StringData(row["mac-address"]),
		"channelBand":      llx.StringData(row["channel.band"]),
		"channelFrequency": llx.StringData(row["channel.frequency"]),
		"channelWidth":     llx.StringData(row["channel.width"]),
		"running":          boolField(row, "running"),
		"disabled":         boolField(row, "disabled"),
		"comment":          llx.StringData(row["comment"]),
	})
	if err != nil {
		return nil, err
	}
	wifi := res.(*mqlMikrotikInterfaceWifi)
	wifi.cacheMasterInterface = masterInterfaceName(row["master-interface"])
	wifi.cacheRow = row
	return res, nil
}

// effectiveSettings resolves ssid, mode and authentication types once per
// interface. The profile lists come from the connection's print cache, so each
// menu is read from the device at most once per scan.
func (r *mqlMikrotikInterfaceWifi) effectiveSettings() (wifiSettings, error) {
	r.settingsLock.Lock()
	defer r.settingsLock.Unlock()
	if !r.settingsFetched {
		r.settings, r.settingsErr = resolveWifiSettings(r.cacheRow, mikrotikConn(r.MqlRuntime).Print)
		r.settingsFetched = true
	}
	return r.settings, r.settingsErr
}

func (r *mqlMikrotikInterfaceWifi) ssid() (string, error) {
	s, err := r.effectiveSettings()
	return s.ssid, err
}

func (r *mqlMikrotikInterfaceWifi) mode() (string, error) {
	s, err := r.effectiveSettings()
	return s.mode, err
}

func (r *mqlMikrotikInterfaceWifi) authenticationTypes() ([]any, error) {
	s, err := r.effectiveSettings()
	if err != nil {
		return nil, err
	}
	return s.authenticationTypes, nil
}

func (r *mqlMikrotikInterfaceWifi) encryption() ([]any, error) {
	s, err := r.effectiveSettings()
	if err != nil {
		return nil, err
	}
	return s.encryption, nil
}

func (r *mqlMikrotikInterfaceWifi) groupEncryption() (string, error) {
	s, err := r.effectiveSettings()
	return s.groupEncryption, err
}

func (r *mqlMikrotikInterfaceWifi) managementEncryption() (string, error) {
	s, err := r.effectiveSettings()
	return s.managementEncryption, err
}

func (r *mqlMikrotikInterfaceWifi) managementProtection() (string, error) {
	s, err := r.effectiveSettings()
	if err != nil {
		return "", err
	}
	if !s.managementProtectionSet {
		r.ManagementProtection.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return s.managementProtection, nil
}

const (
	wifiConfigurationMenu = "/interface/wifi/configuration"
	wifiSecurityMenu      = "/interface/wifi/security"

	// defaultWifiMode is the mode RouterOS uses when no level sets one.
	defaultWifiMode = "ap"
	// defaultWifiCipher is the unicast and multicast cipher RouterOS uses when
	// no level sets security.encryption or security.group-encryption.
	defaultWifiCipher = "ccmp"
	// defaultWifiManagementCipher is the protected management frame cipher
	// RouterOS uses when no level sets security.management-encryption.
	defaultWifiManagementCipher = "cmac"
)

// wifiSettings holds the effective values of an /interface/wifi row after
// inheritance from its profiles.
type wifiSettings struct {
	ssid                string
	mode                string
	authenticationTypes []any

	encryption           []any
	groupEncryption      string
	managementEncryption string
	// managementProtection is only meaningful when managementProtectionSet is
	// true; RouterOS derives it from the authentication types otherwise.
	managementProtection    string
	managementProtectionSet bool
}

// wifiPrinter returns the rows of a RouterOS menu, as MikrotikConnection.Print does.
type wifiPrinter func(menu string) ([]map[string]string, error)

// resolveWifiSettings computes the values an interface actually uses. RouterOS 7
// takes each setting from the first of these that sets it
// (https://help.mikrotik.com/docs/spaces/ROS/pages/224559120/WiFi, "Configuration
// profiles"):
//
//  1. the interface itself (dotted keys such as configuration.mode)
//  2. a profile assigned to the interface (security=<name>)
//  3. the configuration profile assigned to the interface (configuration=<name>)
//  4. a profile assigned to that configuration profile (its security=<name>)
//
// and otherwise falls back to the documented defaults: mode ap, ccmp for the
// unicast and multicast ciphers, cmac for management frames, and for
// authentication types an empty list (an open network) that a passphrase or an
// EAP username and password extend. Management frame protection has no fixed
// default (RouterOS derives it from the authentication types), so it stays
// unset when no level sets it.
//
// It is correct whether /interface/wifi/print reports inherited values or only
// those set on the interface: an inherited value already on the row wins at
// step 1. Profile menus are read only when a step needs them, and a referenced
// profile that cannot be read or found is an error, never a silent default.
func resolveWifiSettings(row map[string]string, readMenu wifiPrinter) (wifiSettings, error) {
	printMenu := memoizeWifiPrinter(readMenu)

	var conf map[string]string
	if name := row["configuration"]; name != "" {
		var err error
		if conf, err = wifiProfile(printMenu, wifiConfigurationMenu, name); err != nil {
			return wifiSettings{}, err
		}
	}

	// security profiles referenced from the interface and from its
	// configuration profile, loaded only when referenced
	var ifaceSec, confSec map[string]string
	if name := row["security"]; name != "" {
		var err error
		if ifaceSec, err = wifiProfile(printMenu, wifiSecurityMenu, name); err != nil {
			return wifiSettings{}, err
		}
	}
	if name := conf["security"]; name != "" {
		var err error
		if confSec, err = wifiProfile(printMenu, wifiSecurityMenu, name); err != nil {
			return wifiSettings{}, err
		}
	}

	// configuration properties: on the interface as configuration.<prop>, on
	// the configuration profile as <prop>. An empty mode or ssid is not a
	// setting, so it does not stop the search.
	configValue := func(prop string) (string, bool) {
		return firstSet(
			nonEmpty(lookup(row, "configuration."+prop)),
			nonEmpty(lookup(conf, prop)),
		)
	}
	// security properties: steps 1 to 4 in order
	securityValue := func(prop string) (string, bool) {
		return firstSet(
			lookup(row, "security."+prop),
			lookup(ifaceSec, prop),
			lookup(conf, "security."+prop),
			lookup(confSec, prop),
		)
	}

	res := wifiSettings{mode: defaultWifiMode}
	if v, ok := configValue("mode"); ok {
		res.mode = v
	}
	res.ssid, _ = configValue("ssid")

	// cipher and protection properties: an empty value is not a setting, so it
	// does not stop the search and never reports an empty cipher
	nonEmptySecurityValue := func(prop, def string) string {
		v, ok := firstSet(
			nonEmpty(lookup(row, "security."+prop)),
			nonEmpty(lookup(ifaceSec, prop)),
			nonEmpty(lookup(conf, "security."+prop)),
			nonEmpty(lookup(confSec, prop)),
		)
		if !ok {
			return def
		}
		return v
	}
	res.encryption = splitList(nonEmptySecurityValue("encryption", defaultWifiCipher))
	res.groupEncryption = nonEmptySecurityValue("group-encryption", defaultWifiCipher)
	res.managementEncryption = nonEmptySecurityValue("management-encryption", defaultWifiManagementCipher)
	if v := nonEmptySecurityValue("management-protection", ""); v != "" {
		res.managementProtection = v
		res.managementProtectionSet = true
	}

	if v, ok := securityValue("authentication-types"); ok {
		res.authenticationTypes = splitList(v)
		return res, nil
	}

	// No level sets authentication-types, so the default list applies: empty,
	// extended by a passphrase and by EAP credentials.
	auth := []any{}
	if v, _ := securityValue("passphrase"); v != "" {
		if strings.HasPrefix(res.mode, "station") {
			auth = append(auth, "wpa-psk", "wpa2-psk")
		} else {
			auth = append(auth, "wpa2-psk")
		}
	}
	user, _ := securityValue("eap-username")
	pass, _ := securityValue("eap-password")
	if user != "" && pass != "" {
		auth = append(auth, "wpa-eap", "wpa2-eap")
	}
	res.authenticationTypes = auth
	return res, nil
}

// memoizeWifiPrinter reads each menu at most once, so an interface and its
// configuration profile that both reference security profiles share one read.
func memoizeWifiPrinter(printMenu wifiPrinter) wifiPrinter {
	type result struct {
		rows []map[string]string
		err  error
	}
	seen := map[string]result{}
	return func(menu string) ([]map[string]string, error) {
		if r, ok := seen[menu]; ok {
			return r.rows, r.err
		}
		rows, err := printMenu(menu)
		seen[menu] = result{rows: rows, err: err}
		return rows, err
	}
}

// wifiProfile returns the row named name from a WiFi profile menu.
func wifiProfile(printMenu wifiPrinter, menu, name string) (map[string]string, error) {
	rows, err := printMenu(menu)
	if err != nil {
		return nil, fmt.Errorf("cannot read %s to resolve profile %q: %w", menu, name, err)
	}
	for _, row := range rows {
		if row["name"] == name {
			return row, nil
		}
	}
	return nil, llx.NotFound(fmt.Errorf("profile %q is not in %s", name, menu))
}

type wifiValue struct {
	v  string
	ok bool
}

func lookup(row map[string]string, key string) wifiValue {
	v, ok := row[key]
	return wifiValue{v: v, ok: ok}
}

func nonEmpty(v wifiValue) wifiValue {
	v.ok = v.ok && v.v != ""
	return v
}

// firstSet returns the first value that is present, in priority order.
func firstSet(values ...wifiValue) (string, bool) {
	for _, v := range values {
		if v.ok {
			return v.v, true
		}
	}
	return "", false
}

func (r *mqlMikrotik) wifiInterfaces() ([]any, error) {
	// /interface/wifi only exists on RouterOS 7 with the wifi package; on older
	// or non-WiFi devices PrintOptional returns an empty list instead of erroring.
	rows, err := mikrotikConn(r.MqlRuntime).PrintOptional("/interface/wifi")
	if err != nil {
		return nil, err
	}
	return buildList(r.MqlRuntime, rows, newMikrotikWifiInterface)
}

func (r *mqlMikrotikInterfaceWifi) masterInterface() (*mqlMikrotikInterface, error) {
	if r.cacheMasterInterface == "" {
		r.MasterInterface.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return interfaceByName(r.MqlRuntime, r.cacheMasterInterface)
}

// masterInterfaceName normalizes RouterOS's "none" sentinel (used by physical
// radios that have no parent interface) to an empty string.
func masterInterfaceName(v string) string {
	if v == "none" {
		return ""
	}
	return v
}
