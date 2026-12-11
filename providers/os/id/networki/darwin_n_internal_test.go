// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package networki

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func darwinPlist(entries string) []byte {
	return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Interfaces</key>
	<array>` + entries + `</array>
</dict>
</plist>`)
}

func TestParseDarwinNetworkInterfacesPlist(t *testing.T) {
	content := darwinPlist(`
		<!-- Measured: MacBook Pro, macOS 27.2.1, 2026-12-10 -->
		<dict>
			<key>Active</key><true/>
			<key>BSD Name</key><string>en0</string>
			<key>SCNetworkInterfaceInfo</key>
			<dict><key>UserDefinedName</key><string>Wi-Fi</string></dict>
			<key>SCNetworkInterfaceType</key><string>IEEE80211</string>
		</dict>
		<!-- Measured: same host, a USB 2.5G Ethernet adapter -->
		<dict>
			<key>Active</key><true/>
			<key>BSD Name</key><string>en9</string>
			<key>SCNetworkInterfaceInfo</key>
			<dict><key>UserDefinedName</key><string>USB 10/100/1G/2.5G LAN</string></dict>
			<key>SCNetworkInterfaceType</key><string>Ethernet</string>
		</dict>
		<!-- Synthetic: an entry without SCNetworkInterfaceInfo; no target showed this. -->
		<dict>
			<key>BSD Name</key><string>en5</string>
		</dict>
		<!-- Synthetic: surrounding whitespace in the name; no target showed this. -->
		<dict>
			<key>BSD Name</key><string>en6</string>
			<key>SCNetworkInterfaceInfo</key>
			<dict><key>UserDefinedName</key><string>  Dock Ethernet </string></dict>
		</dict>
		<!-- Synthetic: a hidden interface is left out. -->
		<dict>
			<key>BSD Name</key><string>en8</string>
			<key>HiddenInterface</key><true/>
			<key>SCNetworkInterfaceInfo</key>
			<dict><key>UserDefinedName</key><string>Hidden</string></dict>
		</dict>
		<!-- Synthetic: an entry without a BSD name is skipped. -->
		<dict>
			<key>SCNetworkInterfaceInfo</key>
			<dict><key>UserDefinedName</key><string>Nameless</string></dict>
		</dict>
	`)

	interfaces, err := parseDarwinNetworkInterfacesPlist(content)
	require.NoError(t, err)

	got := map[string]string{}
	for _, iface := range interfaces {
		got[iface.Name] = iface.DisplayName
	}
	assert.Equal(t, map[string]string{
		"en0": "Wi-Fi",
		"en9": "USB 10/100/1G/2.5G LAN",
		"en5": "",
		"en6": "Dock Ethernet",
	}, got)
}

func TestParseDarwinNetworkInterfacesPlistMalformed(t *testing.T) {
	_, err := parseDarwinNetworkInterfacesPlist([]byte("not a plist"))
	assert.Error(t, err)
}

func TestLabelInterfaces(t *testing.T) {
	interfaces := []Interface{
		{Name: "en0"},
		{Name: "en9"},
		{Name: "lo0"},
		{Name: "en1", DisplayName: "already named"},
	}
	known := []Interface{
		{Name: "en0", DisplayName: "Wi-Fi"},
		{Name: "en9", DisplayName: "USB 10/100/1G/2.5G LAN"},
		{Name: "en1", DisplayName: "Thunderbolt 1"},
		// The plist remembers adapters that are not attached; they must not
		// be added.
		{Name: "en7", DisplayName: "USB 10/100/1000 LAN"},
	}

	labelInterfaces(interfaces, known)

	require.Len(t, interfaces, 4)
	assert.Equal(t, "Wi-Fi", interfaces[0].DisplayName)
	assert.Equal(t, "USB 10/100/1G/2.5G LAN", interfaces[1].DisplayName)
	assert.Empty(t, interfaces[2].DisplayName)
	assert.Equal(t, "already named", interfaces[3].DisplayName)
}
