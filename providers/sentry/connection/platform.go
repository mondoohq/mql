// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/url"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const PlatformSentryOrganization = "sentry-organization"

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/sentry.json so the CLI and generated docs can list what
// the provider supports.
var Platforms = []*plugin.PlatformInfo{
	{Name: PlatformSentryOrganization, Title: "Sentry Organization", Family: []string{"sentry"}, Kind: []string{"api"}, Runtime: []string{"sentry"}},
}

const platformIdSentryOrganization = "//platformid.api.mondoo.app/runtime/sentry/"

// PlatformByName returns the catalog entry with the given name, or nil.
func PlatformByName(name string) *plugin.PlatformInfo {
	for _, p := range Platforms {
		if p.Name == name {
			return p
		}
	}
	return nil
}

// NewSentryOrganizationPlatform returns the platform for an organization
// asset, built from its catalog entry.
func NewSentryOrganizationPlatform(host, org string) *inventory.Platform {
	pf := &inventory.Platform{
		// A self-hosted server under a sub-path has a / in its host; escape it
		// so the host stays one segment.
		TechnologyUrlSegments: []string{"saas", "sentry", url.PathEscape(host), org},
	}
	PlatformByName(PlatformSentryOrganization).Apply(pf)
	return pf
}

// ServerHost is the host (with port, when one is set) of the Sentry server.
// An organization slug is unique per server, so host and slug key the asset.
func ServerHost(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return baseURL
	}
	if u.Path != "" && u.Path != "/" {
		return u.Host + u.Path
	}
	return u.Host
}

// NewSentryOrganizationIdentifier returns the stable platform id of an
// organization on a server.
func NewSentryOrganizationIdentifier(host, org string) string {
	return platformIdSentryOrganization + "hosts/" + host + "/organizations/" + org
}
