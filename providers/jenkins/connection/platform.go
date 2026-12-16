// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/url"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// platformIDPrefix is the platform id prefix of a Jenkins controller.
const platformIDPrefix = "//platformid.api.mondoo.app/runtime/jenkins/address/"

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/jenkins.json so the CLI and generated docs can
// list what the provider supports. Add an entry here for every platform your
// asset discovery produces.
var Platforms = []*plugin.PlatformInfo{
	{Name: "jenkins", Title: "Jenkins", Family: []string{"jenkins"}, Kind: []string{"api"}, Runtime: []string{"jenkins"}},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// NewJenkinsPlatform describes a Jenkins controller asset, from its catalog
// entry. version is the Jenkins core version, which `asset.version` reports.
func NewJenkinsPlatform(version string) *inventory.Platform {
	pf := &inventory.Platform{}
	PlatformByName("jenkins").Apply(pf)
	pf.Version = version
	return pf
}

// PlatformID returns the platform id of the controller at baseURL.
//
// It identifies the controller by its address: the host, the port when it is
// not the default one of the scheme, and the context path. The scheme is left
// out, so a controller reached over http and over https is one asset, and the
// host is lower-cased because host names do not distinguish case. The path
// keeps its case: "/ci" and "/CI" can be two controllers behind one proxy.
func PlatformID(baseURL string) string {
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return platformIDPrefix + strings.ToLower(baseURL)
	}
	host := strings.ToLower(u.Hostname())
	if strings.Contains(host, ":") {
		// An IPv6 literal.
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" && port != defaultPort(u.Scheme) {
		host += ":" + port
	}
	return platformIDPrefix + host + strings.TrimRight(u.EscapedPath(), "/")
}

func defaultPort(scheme string) string {
	switch strings.ToLower(scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}
