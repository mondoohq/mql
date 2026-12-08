// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/packages"
	"go.mondoo.com/mql/utils/syncx"
)

// A listing that cannot tell whether a newer version exists reports outdated
// as null, so homebrew.packages.list.none(outdated) no longer passes on a
// guess.
func TestHomebrewOutdatedUnknownIsNull(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}

	create := func(pkg packages.HomebrewPackage) *mqlHomebrewPackage {
		res, err := CreateResource(runtime, "homebrew.package", map[string]*llx.RawData{
			"__id":     llx.StringData("homebrew.package/formula/" + pkg.Name),
			"name":     llx.StringData(pkg.Name),
			"outdated": brewOutdated(pkg),
		})
		require.NoError(t, err)
		return res.(*mqlHomebrewPackage)
	}

	unknown := create(packages.HomebrewPackage{Name: "hello", OutdatedUnknown: true})
	assert.True(t, unknown.Outdated.IsNull())

	known := create(packages.HomebrewPackage{Name: "jq", Outdated: false})
	assert.False(t, known.Outdated.IsNull())
	assert.False(t, known.Outdated.Data)

	outdated := create(packages.HomebrewPackage{Name: "g03hello", Outdated: true})
	assert.True(t, outdated.Outdated.Data)
}

func TestHomebrewEtcPaths(t *testing.T) {
	assert.Equal(t, []string{"/opt/homebrew/etc/nginx/nginx.conf", "/usr/local/etc/nginx/nginx.conf"}, homebrewEtcPaths("nginx/nginx.conf"))
}

// Measured: Homebrew's squid 7.8 on a macOS 26.6.2 VM keeps squid.conf in
// /opt/homebrew/etc, 2026-12-05. Synthetic: the Intel prefix, nothing
// installed, and a Linux host with the same file, which keeps its platform
// default. Fails if homebrewConf ignores the platform or the prefix order.
func TestHomebrewConf(t *testing.T) {
	conf := func(platform string, files ...string) (string, bool) {
		m := map[string]string{"/etc/hosts": "x"}
		for _, f := range files {
			m[f] = "x"
		}
		pf := macosPlatform
		if platform == "debian" {
			pf = debianPlatform
		}
		rt, _ := mockRuntime(t, pf, m, nil)
		return homebrewConf(rt.Connection.(shared.Connection), "squid.conf")
	}

	p, ok := conf("macos", "/opt/homebrew/etc/squid.conf", "/usr/local/etc/squid.conf")
	assert.True(t, ok)
	assert.Equal(t, "/opt/homebrew/etc/squid.conf", p)
	p, ok = conf("macos", "/usr/local/etc/squid.conf")
	assert.True(t, ok)
	assert.Equal(t, "/usr/local/etc/squid.conf", p)
	_, ok = conf("macos")
	assert.False(t, ok)
	_, ok = conf("debian", "/opt/homebrew/etc/squid.conf")
	assert.False(t, ok)
}
