// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

// A path named explicitly must exist, as with snmpd.config, nginx.conf and
// haproxy.config: reading it as an empty configuration let
// localInterfaces.all(_ == "127.0.0.1") and acls.none(...) pass on a file
// that is not there. A missing default location still means not installed.
func TestSquidExplicitMissingConfigPaths(t *testing.T) {
	t.Run("squid.conf", func(t *testing.T) {
		rt := missingPathRuntime(t, rhel9Platform, map[string]*mock.MockFileData{}, nil)
		res, err := NewResource(rt, "squid.conf", map[string]*llx.RawData{"path": llx.StringData("/nonexistent/squid.conf")})
		require.NoError(t, err)
		conf := res.(*mqlSquidConf)
		assert.ErrorContains(t, conf.GetAcls().Error, "/nonexistent/squid.conf")

		rt = missingPathRuntime(t, rhel9Platform, map[string]*mock.MockFileData{}, nil)
		res, err = NewResource(rt, "squid.conf", nil)
		require.NoError(t, err)
		acls := res.(*mqlSquidConf).GetAcls()
		require.NoError(t, acls.Error)
		assert.Empty(t, acls.Data)
	})
}

// homebrewSquidConf is Homebrew squid 7.8's stock squid.conf on a macOS
// 26.6.2 VM, trimmed to its access rules and port.
// Measured: macOS 26.6.2 VM, 2026-12-05.
const homebrewSquidConf = `acl localnet src 10.0.0.0/8
http_access deny !Safe_ports
http_access allow localhost manager
http_access deny manager
http_access allow localhost
http_access deny all
http_port 3128
`

// macOS is in the bsd family, which mapped Homebrew's squid to FreeBSD's
// /usr/local/etc/squid/squid.conf, so the configuration was never read and
// accessRules.none(...) passed on an empty list. Fails if squidConfPath does
// not look in the Homebrew prefix first on a Mac.
func TestSquidConfHomebrew(t *testing.T) {
	rt, _ := mockRuntime(t, macosPlatform, map[string]string{"/opt/homebrew/etc/squid.conf": homebrewSquidConf}, nil)
	conf := squidConfOf(t, rt)
	file := conf.GetFile()
	require.NoError(t, file.Error)
	require.NotNil(t, file.Data)
	assert.Equal(t, "/opt/homebrew/etc/squid.conf", file.Data.Path.Data)
	ports := conf.GetHttpPorts()
	require.NoError(t, ports.Error)
	assert.Len(t, ports.Data, 1)
	rules := conf.GetAccessRules()
	require.NoError(t, rules.Error)
	assert.Len(t, rules.Data, 5)
}
