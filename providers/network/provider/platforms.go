// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider can emit.
//
// A name is a domain and an address is a host: `cnspec scan host
// example.com` connects as the domain and discovers a host per address it
// resolves to. Hosts scanned by name before domains existed keep the `host`
// platform.
var Platforms = []*plugin.PlatformInfo{
	{
		Name:   "host",
		Title:  "Network Host",
		Family: []string{"network"},
		Kind:   []string{"network"},
	},
	{
		Name:   "domain",
		Title:  "Domain",
		Family: []string{"network"},
		Kind:   []string{"network"},
	},
	{
		Name:   "domain-namespace",
		Title:  "Domain Namespace",
		Family: []string{"network"},
		Kind:   []string{"network"},
	},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the static platform catalog entry for the given name.
func PlatformByName(name string) (*plugin.PlatformInfo, bool) {
	p, ok := platformsByName[name]
	return p, ok
}
