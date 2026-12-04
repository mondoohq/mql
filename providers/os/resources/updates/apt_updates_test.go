// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package updates

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func countByCategory(list []OperatingSystemUpdate) map[string]int {
	res := map[string]int{}
	for _, u := range list {
		res[u.Category]++
	}
	return res
}

func TestParseAptUpgradable(t *testing.T) {
	tests := []struct {
		name     string
		file     string
		total    int
		security int
		secPkg   string
		updPkg   string
	}{
		{
			// Measured: ubuntu:noble-20240423 container (Ubuntu 24.04 LTS,
			// apt 2.7.14), 2026-12-04, after `apt-get update`:
			// `LC_ALL=C apt list --upgradable`. 67 packages by cut/sort, 41
			// of them with a -security suite by grep.
			name: "ubuntu 24.04", file: "testdata/apt_upgradable_ubuntu2404.txt",
			total: 67, security: 41, secPkg: "apt", updPkg: "base-files",
		},
		{
			// Measured: debian:12.1 container (Debian 12, apt 2.6.1),
			// 2026-12-04, after `apt-get update`. 49 packages, 15 of them
			// from oldstable-security.
			name: "debian 12", file: "testdata/apt_upgradable_debian12.txt",
			total: 49, security: 15, secPkg: "apt", updPkg: "bash",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f, err := os.Open(tc.file)
			require.NoError(t, err)
			defer f.Close()

			list, err := ParseAptUpgradable(f)
			require.NoError(t, err)
			assert.Len(t, list, tc.total)
			assert.Equal(t, map[string]int{
				AptCategorySecurity: tc.security,
				AptCategoryUpdates:  tc.total - tc.security,
			}, countByCategory(list))

			sec := findOSUpdate(list, tc.secPkg)
			require.NotNil(t, sec)
			assert.Equal(t, AptCategorySecurity, sec.Category)
			assert.Equal(t, DebOSUpdateFormat, sec.Format)
			assert.True(t, sec.SeverityUnknown)
			assert.True(t, sec.RestartUnknown)

			upd := findOSUpdate(list, tc.updPkg)
			require.NotNil(t, upd)
			assert.Equal(t, AptCategoryUpdates, upd.Category)
		})
	}

	t.Run("multi-arch package is one update", func(t *testing.T) {
		// Synthetic: a package installed for two architectures, only one of
		// whose candidates is listed with the security suite; no target
		// showed this.
		input := strings.Join([]string{
			"Listing...",
			"libc6/jammy-updates 2.35-0ubuntu3.8 amd64 [upgradable from: 2.35-0ubuntu3.7]",
			"libc6:i386/jammy-updates,jammy-security 2.35-0ubuntu3.8 i386 [upgradable from: 2.35-0ubuntu3.7]",
			"zlib1g/noble-infra-security 1:1.3.dfsg-3.1ubuntu2.1+esm1 arm64 [upgradable from: 1:1.3.dfsg-3.1ubuntu2.1]",
		}, "\n")
		list, err := ParseAptUpgradable(strings.NewReader(input))
		require.NoError(t, err)
		require.Len(t, list, 2)
		assert.Equal(t, "libc6", list[0].Name)
		assert.Equal(t, AptCategorySecurity, list[0].Category)
		assert.Equal(t, "zlib1g", list[1].Name)
		assert.Equal(t, AptCategorySecurity, list[1].Category)
	})

	t.Run("malformed lines and empty output", func(t *testing.T) {
		// Synthetic: lines apt list prints that are not packages, and lines
		// cut short.
		input := strings.Join([]string{
			"WARNING: apt does not have a stable CLI interface. Use with caution in scripts.",
			"Listing...",
			"vim/noble-updates 2:9.1.0016-1ubuntu7.1 arm64",
			"broken line",
		}, "\n")
		list, err := ParseAptUpgradable(strings.NewReader(input))
		require.NoError(t, err)
		assert.Empty(t, list)

		list, err = ParseAptUpgradable(strings.NewReader(""))
		require.NoError(t, err)
		assert.Empty(t, list)
	})
}

// Measured: `apt-cache policy` in a fresh debian:12.1 container, which has no
// package indexes, 2026-12-04.
const aptPolicyNoIndexes = `Package files:
 100 /var/lib/dpkg/status
     release a=now
Pinned packages:
`

// Synthetic: trimmed to the one index line AptHasPackageIndexes looks for.
const aptPolicyWithIndexes = `Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 http://deb.debian.org/debian bookworm/main arm64 Packages
Pinned packages:
`

func newAptMock(t *testing.T, list, policy *mock.Command) *AptUpdateManager {
	t.Helper()
	cmds := map[string]*mock.Command{aptListUpgradableCmd: list}
	if policy != nil {
		cmds[aptPolicyCmd] = policy
	}
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}},
	}, mock.WithData(&mock.TomlData{Commands: cmds}))
	require.NoError(t, err)
	return &AptUpdateManager{conn: conn}
}

func TestAptUpdateManagerList(t *testing.T) {
	// Measured: what apt list prints with nothing upgradable, debian:12.1.
	nothing := &mock.Command{Stdout: "Listing...\n"}

	t.Run("nothing upgradable with indexes", func(t *testing.T) {
		um := newAptMock(t, nothing, &mock.Command{Stdout: aptPolicyWithIndexes})
		list, err := um.List()
		require.NoError(t, err)
		assert.Empty(t, list)
	})

	t.Run("no indexes structured", func(t *testing.T) {
		setStructuredErrors(t, true)
		um := newAptMock(t, nothing, &mock.Command{Stdout: aptPolicyNoIndexes})
		_, err := um.List()
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_FOUND, llx.KindOf(err))
	})

	t.Run("no indexes legacy", func(t *testing.T) {
		setStructuredErrors(t, false)
		um := newAptMock(t, nothing, &mock.Command{Stdout: aptPolicyNoIndexes})
		_, err := um.List()
		require.EqualError(t, err, "apt has no package indexes, run apt-get update as root")
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	})

	t.Run("cache refused", func(t *testing.T) {
		// Synthetic: apt's message when it cannot open its package cache.
		stderr := "E: Could not open file /var/cache/apt/pkgcache.bin - open (13: Permission denied)"
		setStructuredErrors(t, true)
		um := newAptMock(t, &mock.Command{Stderr: stderr, ExitStatus: 100}, nil)
		_, err := um.List()
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
		assert.Contains(t, err.Error(), stderr)
	})

	t.Run("apt not installed", func(t *testing.T) {
		um := newAptMock(t, &mock.Command{ExitStatus: 127}, nil)
		_, err := um.List()
		assert.EqualError(t, err, "apt is not installed, cannot list upgradable packages")
	})
}
