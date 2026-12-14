// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
)

func TestSudoersPathsForPlatform(t *testing.T) {
	tests := []struct {
		platform string
		expected []string
	}{
		{"freebsd", []string{"/usr/local/etc/sudoers"}},
		{"dragonflybsd", []string{"/usr/local/etc/sudoers"}},
		{"openbsd", []string{"/usr/local/etc/sudoers"}},
		{"netbsd", []string{"/usr/pkg/etc/sudoers"}},
		{"aix", []string{"/etc/sudoers", "/opt/freeware/etc/sudoers"}},
		{"debian", []string{"/etc/sudoers"}},
		{"ubuntu", []string{"/etc/sudoers"}},
		{"redhat", []string{"/etc/sudoers"}},
		{"macos", []string{"/etc/sudoers"}},
	}

	for _, tt := range tests {
		t.Run(tt.platform, func(t *testing.T) {
			assert.Equal(t, tt.expected, sudoersPathsForPlatform(connWithPlatform(tt.platform)))
		})
	}

	t.Run("nil platform", func(t *testing.T) {
		conn := &mockConn{asset: &inventory.Asset{}}
		assert.Equal(t, []string{"/etc/sudoers"}, sudoersPathsForPlatform(conn))
	})
}

// A Defaults line with a comma-separated list yields one sudoers.default per
// setting, each with the line's file, number and raw text.
func TestSudoersDefaultsList(t *testing.T) {
	fixturePath, err := filepath.Abs("testdata/sudoers_defaults_freebsd.toml")
	require.NoError(t, err)

	asset := &inventory.Asset{
		Platform: &inventory.Platform{
			Name:   "freebsd",
			Family: []string{"bsd", "unix"},
		},
	}
	conn, err := mock.New(0, asset, mock.WithPath(fixturePath))
	require.NoError(t, err)

	runtime := &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
	raw, err := CreateResource(runtime, "sudoers", nil)
	require.NoError(t, err)

	defaults := raw.(*mqlSudoers).GetDefaults()
	require.NoError(t, defaults.Error)

	type setting struct {
		line      int64
		scope     string
		target    string
		parameter string
		value     string
		operation string
		negated   bool
	}
	var got []setting
	ids := map[string]bool{}
	for _, d := range defaults.Data {
		def := d.(*mqlSudoersDefault)
		got = append(got, setting{
			def.LineNumber.Data, def.Scope.Data, def.Target.Data, def.Parameter.Data,
			def.Value.Data, def.Operation.Data, def.Negated.Data,
		})
		ids[def.__id] = true
	}
	assert.Equal(t, []setting{
		{2, "global", "", "env_reset", "", "", false},
		{2, "global", "", "timestamp_timeout", "15", "=", false},
		{3, "global", "", "use_pty", "", "", false},
		{3, "global", "", "logfile", "/var/log/sudo.log", "=", false},
		{4, "user", "%wheel", "lecture", "", "", true},
		{4, "user", "%wheel", "passwd_tries", "2", "=", false},
		{5, "command", "/usr/sbin/pkg", "env_keep", "PKG_DBDIR, PKG_CACHEDIR", "+=", false},
	}, got)
	// every setting is its own resource, not the cached first one of its line
	assert.Len(t, ids, 7)
	assert.Equal(t, "Defaults env_reset, timestamp_timeout=15",
		defaults.Data[1].(*mqlSudoersDefault).Raw.Data)
}

// sudoers("<path>") reads the path as sudo reads a root file or an
// includedir. It used to read only the file named, or every file under the
// directory.
func TestSudoersPathFollowsIncludes(t *testing.T) {
	// Measured: Debian 13 (sudo 1.9.16p2), 2026-12-04. visudo -c -f
	// /root/v/sudoers printed "parsed OK" for sudoers, extra and d/ok only,
	// and cvtsudoers -f json listed the rules of hank and gina.
	debian := &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}}
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/root/v/sudoers", []byte("Defaults env_reset\n@include extra\n@includedir /root/v/d\n"))
	writeMemFSFile(t, mem, "/root/v/extra", []byte("hank ALL=(ALL) ALL\n"))
	writeMemFSFile(t, mem, "/root/v/d/ok", []byte("gina ALL=(ALL) ALL\n"))
	writeMemFSFile(t, mem, "/root/v/d/skip.conf", []byte("ivan ALL=(ALL) ALL\n"))
	writeMemFSFile(t, mem, "/root/v/d/old~", []byte("jane ALL=(ALL) ALL\n"))
	writeMemFSFile(t, mem, "/root/v/d/sub/inner", []byte("kim ALL=(ALL) ALL\n"))

	paths := func(path string) []string {
		raw, err := NewResource(memFSRuntimeOn(t, mem, debian), "sudoers", map[string]*llx.RawData{"path": llx.StringData(path)})
		require.NoError(t, err)
		files := raw.(*mqlSudoers).GetFiles()
		require.NoError(t, files.Error)
		var res []string
		for _, f := range files.Data {
			res = append(res, f.(*mqlFile).Path.Data)
		}
		return res
	}

	assert.Equal(t, []string{"/root/v/sudoers", "/root/v/extra", "/root/v/d/ok"}, paths("/root/v/sudoers"))
	// Debian 13: the stock sudoers("<dir>") listed old~, skip.conf and
	// sub/inner as well
	assert.Equal(t, []string{"/root/v/d/ok"}, paths("/root/v/d"))

	raw, err := NewResource(memFSRuntimeOn(t, mem, debian), "sudoers", map[string]*llx.RawData{"path": llx.StringData("/root/v/sudoers")})
	require.NoError(t, err)
	specs := raw.(*mqlSudoers).GetUserSpecs()
	require.NoError(t, specs.Error)
	var users []any
	for _, s := range specs.Data {
		users = append(users, s.(*mqlSudoersUserSpec).Users.Data...)
	}
	assert.Equal(t, []any{"hank", "gina"}, users)
}

// Entries split from one line on ':' are separate resources, not the cached
// first entry of their line.
func TestSudoersColonSeparatedEntryIDs(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{})
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	content := "User_Alias ADMINS = alice : OPS = carol\nADMINS ALL = /bin/a : web1 = /bin/b\n"
	aliases, err := parseSudoersAliases(runtime, "/etc/sudoers", content)
	require.NoError(t, err)
	require.Len(t, aliases, 2)
	assert.Equal(t, "ADMINS", aliases[0].(*mqlSudoersAlias).Name.Data)
	assert.Equal(t, "OPS", aliases[1].(*mqlSudoersAlias).Name.Data)
	assert.Equal(t, "/etc/sudoers:1:user_alias", aliases[0].(*mqlSudoersAlias).__id)

	specs, err := parseSudoersUserSpecs(runtime, "/etc/sudoers", content)
	require.NoError(t, err)
	require.Len(t, specs, 2)
	assert.Equal(t, []any{"/bin/a"}, specs[0].(*mqlSudoersUserSpec).Commands.Data)
	assert.Equal(t, []any{"/bin/b"}, specs[1].(*mqlSudoersUserSpec).Commands.Data)
	assert.Equal(t, "/etc/sudoers:2:user_spec", specs[0].(*mqlSudoersUserSpec).__id)
}
