// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package updates

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

// countByCategorySeverity counts updates per "category/severity".
func countByCategorySeverity(list []OperatingSystemUpdate) map[string]int {
	res := map[string]int{}
	for _, u := range list {
		res[u.Category+"/"+u.Severity]++
	}
	return res
}

func findOSUpdate(list []OperatingSystemUpdate, name string) *OperatingSystemUpdate {
	for i := range list {
		if list[i].Name == name {
			return &list[i]
		}
	}
	return nil
}

func TestParseDnfUpdateinfoList(t *testing.T) {
	t.Run("dnf4 on Rocky Linux 9.3", func(t *testing.T) {
		// Measured: rockylinux:9.3 container, dnf 4.14.0, 2026-12-04, after
		// `dnf makecache`: `dnf -q -C updateinfo list --available`. Expected
		// counts from awk over the same file: 219 distinct advisory IDs.
		f, err := os.Open("testdata/dnf4_updateinfo_rocky93.txt")
		require.NoError(t, err)
		defer f.Close()

		list, err := ParseDnfUpdateinfoList(f)
		require.NoError(t, err)
		assert.Len(t, list, 219)
		assert.Equal(t, map[string]int{
			"security/critical":  1,
			"security/important": 60,
			"security/moderate":  90,
			"security/low":       9,
			"bugfix/":            56,
			"enhancement/":       3,
		}, countByCategorySeverity(list))

		// the first line of the file
		assert.Equal(t, "RLBA-2024:9438", list[0].Name)
		assert.Equal(t, "bugfix", list[0].Category)

		u := findOSUpdate(list, "RLSA-2025:23343")
		require.NotNil(t, u)
		assert.Equal(t, "security", u.Category)
		assert.Equal(t, "moderate", u.Severity)
		assert.Equal(t, RpmOSUpdateFormat, u.Format)
		assert.True(t, u.RestartUnknown)
		assert.False(t, u.SeverityUnknown)
	})

	t.Run("yum on Amazon Linux 2", func(t *testing.T) {
		// Measured: amazonlinux:2.0.20240131.0 container, yum 3.4.3,
		// 2026-12-04: `yum -q -C updateinfo list`. 112 distinct advisory IDs
		// by awk; Amazon Linux 2 prints lowercase severities, with "medium".
		f, err := os.Open("testdata/yum_updateinfo_al2.txt")
		require.NoError(t, err)
		defer f.Close()

		list, err := ParseDnfUpdateinfoList(f)
		require.NoError(t, err)
		assert.Len(t, list, 112)
		assert.Equal(t, map[string]int{
			"security/important": 55,
			"security/medium":    49,
			"security/low":       8,
		}, countByCategorySeverity(list))

		u := findOSUpdate(list, "ALAS2-2026-4045")
		require.NotNil(t, u)
		assert.Equal(t, "security", u.Category)
		assert.Equal(t, "medium", u.Severity)
	})

	t.Run("labels without a severity and malformed lines", func(t *testing.T) {
		// Synthetic: dnf4's "Unknown/Sec." for a severity outside its table,
		// yum's bare "security", a newpackage advisory, and lines that are
		// not advisories; no target showed these.
		input := strings.Join([]string{
			"Loaded plugins: priorities, update-motd",
			"FEDORA-2023-0001 Unknown/Sec. foo-1.0-1.fc38.x86_64",
			"RHSA-2020:0001 security bar-1.0-1.el7.x86_64",
			"RHEA-2020:0002 newpackage baz-1.0-1.el7.x86_64",
			"RHSA-2020:0003 /Sec. qux-1.0-1.el7.x86_64",
			"RHSA-2020:0004 weird quux-1.0-1.el7.x86_64",
			"RHSA-2020:0005 Important/Sec. too many columns here",
			"updateinfo list done",
			"",
			"FEDORA-2023-0001 Unknown/Sec. foo-libs-1.0-1.fc38.x86_64",
		}, "\n")
		list, err := ParseDnfUpdateinfoList(strings.NewReader(input))
		require.NoError(t, err)
		require.Len(t, list, 3)
		assert.Equal(t, OperatingSystemUpdate{ID: "FEDORA-2023-0001", Name: "FEDORA-2023-0001", Category: "security", Severity: "", Format: "rpm", RestartUnknown: true}, list[0])
		assert.Equal(t, "security", list[1].Category)
		assert.Equal(t, "", list[1].Severity)
		assert.Equal(t, "newpackage", list[2].Category)
	})

	t.Run("empty output", func(t *testing.T) {
		// Synthetic: dnf4 prints nothing when no advisory applies.
		list, err := ParseDnfUpdateinfoList(strings.NewReader(""))
		require.NoError(t, err)
		assert.Empty(t, list)
	})
}

func TestParseDnf5AdvisoryJSON(t *testing.T) {
	t.Run("dnf5 on Fedora 41", func(t *testing.T) {
		// Measured: fedora:41 container, dnf5 5.2.17.0, 2026-12-04, after
		// `dnf makecache` and downgrading curl, gnutls, openssl-libs and
		// sqlite-libs to their release versions:
		// `dnf5 -q -C advisory list --available --json`. jq counts 7
		// distinct advisories; curl's covers curl and libcurl.
		f, err := os.Open("testdata/dnf5_advisory_fedora41.json")
		require.NoError(t, err)
		defer f.Close()

		list, err := ParseDnf5AdvisoryJSON(f)
		require.NoError(t, err)
		assert.Len(t, list, 7)
		assert.Equal(t, map[string]int{
			"security/important":   1,
			"security/moderate":    2,
			"security/low":         1,
			"bugfix/":              1,
			"enhancement/moderate": 1,
			"unspecified/":         1,
		}, countByCategorySeverity(list))

		u := findOSUpdate(list, "FEDORA-2025-4daec13254")
		require.NotNil(t, u)
		assert.Equal(t, "security", u.Category)
		assert.Equal(t, "low", u.Severity)
		assert.Equal(t, RpmOSUpdateFormat, u.Format)
		assert.True(t, u.RestartUnknown)
	})

	t.Run("empty and malformed output", func(t *testing.T) {
		// Measured: dnf5 5.2.17.0 prints "[]" when nothing applies.
		list, err := ParseDnf5AdvisoryJSON(strings.NewReader("[]\n"))
		require.NoError(t, err)
		assert.Empty(t, list)

		// Synthetic: no output at all, and output cut short.
		list, err = ParseDnf5AdvisoryJSON(strings.NewReader(""))
		require.NoError(t, err)
		assert.Empty(t, list)

		_, err = ParseDnf5AdvisoryJSON(strings.NewReader(`[{"name":"FEDORA-1"`))
		assert.Error(t, err)
	})
}

func setStructuredErrors(t *testing.T, on bool) {
	t.Helper()
	if on {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	} else {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	}
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
}

func newDnfMock(t *testing.T, tool string, cmd *mock.Command) *DnfUpdateManager {
	t.Helper()
	cmds := map[string]*mock.Command{
		rpmUpdateToolProbe: {Stdout: tool + "\n"},
	}
	if tool == "" {
		cmds[rpmUpdateToolProbe] = &mock.Command{ExitStatus: 127}
	} else {
		cmds[rpmUpdateCommands[rpmUpdateTool(tool)]] = cmd
	}
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "rocky", Family: []string{"redhat", "linux", "unix", "os"}},
	}, mock.WithData(&mock.TomlData{Commands: cmds}))
	require.NoError(t, err)
	return &DnfUpdateManager{conn: conn}
}

func TestDnfUpdateManagerList(t *testing.T) {
	t.Run("runs the tool the probe found", func(t *testing.T) {
		// Synthetic: one advisory per tool, to show each command and parser
		// pairing.
		um := newDnfMock(t, "dnf5", &mock.Command{Stdout: `[{"name":"FEDORA-1","type":"security","severity":"Critical","nevra":"a-1-1.noarch"}]`})
		list, err := um.List()
		require.NoError(t, err)
		require.Len(t, list, 1)
		assert.Equal(t, "critical", list[0].Severity)

		um = newDnfMock(t, "dnf", &mock.Command{Stdout: "RLSA-1 Low/Sec. a-1-1.noarch\n"})
		list, err = um.List()
		require.NoError(t, err)
		require.Len(t, list, 1)
		assert.Equal(t, "low", list[0].Severity)

		um = newDnfMock(t, "yum", &mock.Command{Stdout: "ALAS-1 critical/Sec. a-1-1.noarch\nupdateinfo list done\n"})
		list, err = um.List()
		require.NoError(t, err)
		require.Len(t, list, 1)
		assert.Equal(t, "ALAS-1", list[0].Name)
	})

	t.Run("no dnf or yum", func(t *testing.T) {
		um := newDnfMock(t, "", nil)
		_, err := um.List()
		assert.EqualError(t, err, "neither dnf nor yum is installed, cannot read advisories")
	})

	// Measured: stderr and exit status from the containers above, 2026-12-04.
	// dnf5 as uid 65534 with HOME=/ cannot create its state directory; yum 3
	// as uid 65534 with no cache cannot create one; dnf4 in a fresh
	// rockylinux:9.3 container has no cache.
	failures := []struct {
		name   string
		tool   string
		stderr string
		kind   llx.ErrorKind
	}{
		{"dnf5 non-root", "dnf5", "filesystem error: cannot create directories: Permission denied [/.local/state]", llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"yum non-root", "yum", "Error making cache directory: /var/cache/yum/aarch64/2/amzn2-core error was: [Errno 13] Permission denied: '/var/cache/yum/aarch64'", llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{"dnf4 no cache", "dnf", "Error: Cache-only enabled but no cache for 'baseos'", llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		{"dnf5 no cache", "dnf5", `Cache-only enabled but no cache for repository "fedora"`, llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		// Synthetic: any other failure stays unclassified.
		{"other failure", "dnf", "Error: rpmdb open failed", llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tc := range failures {
		t.Run(tc.name+" structured", func(t *testing.T) {
			setStructuredErrors(t, true)
			um := newDnfMock(t, tc.tool, &mock.Command{Stderr: tc.stderr, ExitStatus: 1})
			list, err := um.List()
			require.Error(t, err)
			assert.Nil(t, list)
			assert.Equal(t, tc.kind, llx.KindOf(err))
			assert.Contains(t, err.Error(), tc.stderr)
		})
		t.Run(tc.name+" legacy", func(t *testing.T) {
			setStructuredErrors(t, false)
			um := newDnfMock(t, tc.tool, &mock.Command{Stderr: tc.stderr, ExitStatus: 1})
			list, err := um.List()
			require.Error(t, err)
			assert.Nil(t, list)
			var llxErr *llx.Error
			assert.False(t, errors.As(err, &llxErr), "v13 returns an unclassified error")
		})
	}
}
