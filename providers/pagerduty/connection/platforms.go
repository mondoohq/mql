// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import "go.mondoo.com/mql/providers-sdk/v1/plugin"

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/pagerduty.json so the CLI and generated docs can list
// what the provider supports.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:    "pagerduty",
		Title:   "PagerDuty",
		Family:  []string{"pagerduty"},
		Kind:    []string{"api"},
		Runtime: []string{"pagerduty"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry with the given name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}
