// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

func TestServerUnitCandidates(t *testing.T) {
	wants := "/etc/systemd/system/multi-user.target.wants/"
	for _, tc := range []struct {
		name    string
		enabled []string
		want    []string
	}{
		{
			// Synthetic: a container image, where nothing is enabled; no
			// target showed this.
			name: "nothing enabled",
			want: []string{"mariadb.service", "mysql.service", "mysqld.service"},
		},
		{
			// Measured: opensuse/leap:15.6 container with mariadb 10.11.15 after
			// linking mariadb@sweep2.service into multi-user.target.wants, the
			// link `systemctl enable mariadb@sweep2` creates, 2026-12-04.
			name:    "instance enabled, main service disabled",
			enabled: []string{"mariadb@sweep2.service"},
			want:    []string{"mariadb@sweep2.service", "mariadb.service", "mysql.service", "mysqld.service"},
		},
		{
			// Synthetic: both enabled, several instances, and units that
			// are no server instance; no target showed this.
			name:    "main service enabled",
			enabled: []string{"mysqld@b.service", "mariadb.service", "mariadb@a.service", "getty@tty1.service", "mariadb@.service", "mariadb-extra@a.socket"},
			want:    []string{"mariadb.service", "mariadb@a.service", "mysqld@b.service", "mysql.service", "mysqld.service"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := afero.NewMemMapFs()
			require.NoError(t, fs.MkdirAll(wants, 0o755))
			for _, unit := range tc.enabled {
				require.NoError(t, afero.WriteFile(fs, wants+unit, nil, 0o644))
			}
			assert.Equal(t, tc.want, serverUnitCandidates(&afero.Afero{Fs: fs}))
		})
	}
}

func TestIsServerInstanceUnit(t *testing.T) {
	// Synthetic: names around the template prefixes; no target showed this.
	for unit, want := range map[string]bool{
		"mariadb@sweep2.service": true,
		"mysql@x.service":        true,
		"mysqld@x.service":       true,
		"mariadb@.service":       false,
		"mariadb.service":        false,
		"mariadb@x.socket":       false,
		"postgresql@15.service":  false,
	} {
		assert.Equal(t, want, isServerInstanceUnit(unit), unit)
	}
}

// userOptionFilesRuntime is a host with two accounts that each keep a
// ~/.my.cnf, the server binary at serverBin, and the directories in deny
// refused to the scan. It is the shape of a SLES host scanned as a non-root
// user, where /root is 0700.
func userOptionFilesRuntime(t *testing.T, serverBin string, deny ...string) *plugin.Runtime {
	t.Helper()
	files := map[string]*mock.MockFileData{
		"/etc/passwd": fileEntry("/etc/passwd",
			"root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\n"),
		"/etc/group":          fileEntry("/etc/group", "root:x:0:\nalice:x:1000:\n"),
		"/root":               dirEntry("/root"),
		"/root/.my.cnf":       fileEntry("/root/.my.cnf", "[client]\nuser=root\n"),
		"/home":               dirEntry("/home"),
		"/home/alice":         dirEntry("/home/alice"),
		"/home/alice/.my.cnf": fileEntry("/home/alice/.my.cnf", "[client]\nuser=alice\n"),
	}
	if serverBin != "" {
		files[serverBin] = fileEntry(serverBin, "ELF")
	}
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix"}},
	}, mock.WithData(&mock.TomlData{Files: files}))
	require.NoError(t, err)
	return &plugin.Runtime{
		Connection: &deniedDirConn{Connection: conn, fs: &deniedDirFs{Fs: conn.FileSystem(), dirs: deny}},
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

func userOptionFilePaths(t *testing.T, list []any) []string {
	t.Helper()
	paths := make([]string, 0, len(list))
	for _, entry := range list {
		f, ok := entry.(*mqlMysqlConfUserOptionFile)
		require.True(t, ok)
		paths = append(paths, f.File.Data.Path.Data)
	}
	return paths
}

// Synthetic: a non-root scan refused a stat of /root/.my.cnf; no target was
// scanned as non-root for this case.
func TestUserOptionFiles_RefusedFileIsForbiddenWithStructuredErrors(t *testing.T) {
	withStructuredErrors(t, true)
	runtime := userOptionFilesRuntime(t, "/usr/sbin/mysqld", "/root")

	_, err := userOptionFiles(runtime, "mysql.conf.userOptionFile")
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden), "got %v", err)
}

// Synthetic: the same refusal without structured errors keeps the v13 shape,
// the files the scan could stat.
func TestUserOptionFiles_RefusedFileIsSkippedWithoutStructuredErrors(t *testing.T) {
	withStructuredErrors(t, false)
	runtime := userOptionFilesRuntime(t, "/usr/sbin/mysqld", "/root")

	list, err := userOptionFiles(runtime, "mysql.conf.userOptionFile")
	require.NoError(t, err)
	assert.Equal(t, []string{"/home/alice/.my.cnf"}, userOptionFilePaths(t, list))
}

// Synthetic: with nothing refused, structured errors change nothing and both
// files are listed.
func TestUserOptionFiles_ListsEveryReadableFile(t *testing.T) {
	withStructuredErrors(t, true)
	runtime := userOptionFilesRuntime(t, "/usr/sbin/mysqld")

	list, err := userOptionFiles(runtime, "mysql.conf.userOptionFile")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/root/.my.cnf", "/home/alice/.my.cnf"}, userOptionFilePaths(t, list))
}
