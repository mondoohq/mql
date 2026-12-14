// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func anyLines(lines ...string) []any {
	out := make([]any, 0, len(lines))
	for _, l := range lines {
		out = append(out, l)
	}
	return out
}

// ntp.conf separates a keyword from its arguments with any run of whitespace.
// The old fixed-prefix match dropped tab-separated lines and kept the extra
// space from double-spaced ones.
func TestNtpConfDirectiveWhitespace(t *testing.T) {
	settings := anyLines(
		"server single.example.net iburst",
		"server  doublespace.example.net iburst",
		"server\ttabbed.example.net iburst",
		"server\t  mixed.example.net",
		"SERVER upper.example.net",
		"restrict default nomodify notrap",
		"restrict\t-6 ::1",
		"fudge  127.127.1.0 stratum 10",
		"serverfoo notadirective.example.net",
		"# server commented.example.net",
	)

	n := &mqlNtpConf{}

	servers, err := n.servers(settings)
	assert.NoError(t, err)
	assert.Equal(t, []any{
		"single.example.net iburst",
		"doublespace.example.net iburst",
		"tabbed.example.net iburst",
		"mixed.example.net",
		"upper.example.net",
	}, servers, "every server line is returned with its arguments cleanly separated")

	restrict, err := n.restrict(settings)
	assert.NoError(t, err)
	assert.Equal(t, []any{
		"default nomodify notrap",
		"-6 ::1",
	}, restrict)

	fudge, err := n.fudge(settings)
	assert.NoError(t, err)
	assert.Equal(t, []any{"127.127.1.0 stratum 10"}, fudge)
}

// A keyword that merely starts with the directive name is not that directive.
func TestNtpConfDoesNotMatchLongerKeywords(t *testing.T) {
	n := &mqlNtpConf{}
	servers, err := n.servers(anyLines("serverfoo host.example.net", "servers host2.example.net"))
	assert.NoError(t, err)
	assert.Empty(t, servers)
}

func TestNtpConfEmptyAndBareDirectives(t *testing.T) {
	n := &mqlNtpConf{}
	servers, err := n.servers(anyLines("server", "server   ", ""))
	assert.NoError(t, err)

	// A "server" line carrying no argument yields an empty value rather than
	// being skipped. chrony.conf shares the helper and behaves the same way, so
	// this pins the current behaviour rather than changing it; such a line is
	// malformed ntp.conf in the first place.
	assert.Equal(t, []any{"", ""}, servers)
}

func TestSolarisNtpConfPath(t *testing.T) {
	// verbatim from an Oracle Solaris 11.4.86 image on OCI
	assert.Equal(t, "/etc/inet/ntp.linklocal", solarisNtpConfPath("/etc/inet/ntp.linklocal\n", 0))
	// the property is unset, or the service is not installed
	assert.Equal(t, "/etc/inet/ntp.conf", solarisNtpConfPath("", 1))
	assert.Equal(t, "/etc/inet/ntp.conf", solarisNtpConfPath("svcprop: Pattern 'svc:/network/ntp:default' doesn't match any entities\n", 1))
	assert.Equal(t, "/etc/inet/ntp.conf", solarisNtpConfPath("\"\"\n", 0))
}

// pool and peer lines are time sources as much as server lines; stock Debian
// and Ubuntu configure only pools.
func TestNtpConfPoolsAndPeers(t *testing.T) {
	settings := anyLines(
		"driftfile /var/lib/ntpsec/ntp.drift",
		"pool 0.debian.pool.ntp.org iburst",
		"pool\t1.debian.pool.ntp.org iburst",
		"server 192.0.2.40 iburst",
		"peer 192.0.2.50",
		"restrict default kod nomodify nopeer noquery limited",
	)
	n := &mqlNtpConf{}

	pools, err := n.pools(settings)
	assert.NoError(t, err)
	assert.Equal(t, []any{"0.debian.pool.ntp.org iburst", "1.debian.pool.ntp.org iburst"}, pools)

	peers, err := n.peers(settings)
	assert.NoError(t, err)
	assert.Equal(t, []any{"192.0.2.50"}, peers)

	servers, err := n.servers(settings)
	assert.NoError(t, err)
	assert.Equal(t, []any{"192.0.2.40 iburst"}, servers)
}

func TestNtpConfPath(t *testing.T) {
	has := func(paths ...string) func(string) bool {
		return func(p string) bool {
			return slices.Contains(paths, p)
		}
	}
	// classic ntp (Debian 9 to 11)
	assert.Equal(t, "/etc/ntp.conf", ntpConfPath(has("/etc/ntp.conf")))
	// NTPsec on Debian 12 and 13: only its own file
	assert.Equal(t, "/etc/ntpsec/ntp.conf", ntpConfPath(has("/etc/ntpsec/ntp.conf")))
	// NTPsec installed over a leftover /etc/ntp.conf
	assert.Equal(t, "/etc/ntpsec/ntp.conf", ntpConfPath(has("/etc/ntp.conf", "/etc/ntpsec/ntp.conf", ntpsecDpkgList)))
	// NTPsec removed (conffile left), classic ntp in use
	assert.Equal(t, "/etc/ntp.conf", ntpConfPath(has("/etc/ntp.conf", "/etc/ntpsec/ntp.conf")))
	// nothing installed
	assert.Equal(t, "/etc/ntp.conf", ntpConfPath(has()))
}

func loadNtp(t *testing.T, files map[string]string, ntpsec bool) *ntpConfig {
	t.Helper()
	cfg, err := loadNtpConfig(chronyFs(t, files), "/etc/ntp.conf", ntpsec)
	require.NoError(t, err)
	return cfg
}

// Measured: SLES 12 SP5 ntpd 4.2.8, from the issue report. The issue gives
// the includefile line and the included file; the rest of its main file is
// not part of the report. ntpd used the included server (ntpq -pn).
func TestLoadNtpConfigIncludefile(t *testing.T) {
	cfg := loadNtp(t, map[string]string{
		"/etc/ntp.conf": "includefile /etc/ntp.d/extra.conf\n",
		"/etc/ntp.d/extra.conf": "server 192.0.2.42 iburst\n" +
			"restrict 192.0.2.42 nomodify\n",
	}, false)

	assert.Equal(t, []string{"/etc/ntp.conf", "/etc/ntp.d/extra.conf"}, cfg.files)
	assert.Equal(t, []string{
		"includefile /etc/ntp.d/extra.conf",
		"server 192.0.2.42 iburst",
		"restrict 192.0.2.42 nomodify",
	}, cfg.settings)

	n := &mqlNtpConf{}
	servers, err := n.servers(llx.TArr2Raw(cfg.settings))
	require.NoError(t, err)
	assert.Equal(t, []any{"192.0.2.42 iburst"}, servers)
	restrict, err := n.restrict(llx.TArr2Raw(cfg.settings))
	require.NoError(t, err)
	assert.Equal(t, []any{"192.0.2.42 nomodify"}, restrict)
}

// Synthetic: an included file includes another; no target showed this.
func TestLoadNtpConfigNestedIncludes(t *testing.T) {
	cfg := loadNtp(t, map[string]string{
		"/etc/ntp.conf":     "includefile /etc/ntp.d/a.conf\nserver 192.0.2.1\n",
		"/etc/ntp.d/a.conf": "peer 192.0.2.2\nincludefile /etc/ntp.d/b.conf\nrestrict 192.0.2.2\n",
		"/etc/ntp.d/b.conf": "pool 192.0.2.3\n",
		"/etc/ntp.d/c.conf": "server 192.0.2.99\n", // never included
	}, false)

	assert.Equal(t, []string{"/etc/ntp.conf", "/etc/ntp.d/a.conf", "/etc/ntp.d/b.conf"}, cfg.files)
	assert.Equal(t, []string{
		"includefile /etc/ntp.d/a.conf",
		"peer 192.0.2.2",
		"includefile /etc/ntp.d/b.conf",
		"pool 192.0.2.3",
		"restrict 192.0.2.2",
		"server 192.0.2.1",
	}, cfg.settings)
}

// Synthetic: a relative includefile path; no target showed this. Classic ntpd
// opens it relative to its working directory, /, and NTPsec relative to the
// including file's directory.
func TestLoadNtpConfigRelativePath(t *testing.T) {
	files := map[string]string{
		"/etc/ntp.conf":         "includefile ntp.d/extra.conf\n",
		"/ntp.d/extra.conf":     "server 192.0.2.10\n",
		"/etc/ntp.d/extra.conf": "server 192.0.2.20\n",
	}

	classic := loadNtp(t, files, false)
	assert.Equal(t, []string{"/etc/ntp.conf", "/ntp.d/extra.conf"}, classic.files)
	assert.Contains(t, classic.settings, "server 192.0.2.10")

	ntpsec := loadNtp(t, files, true)
	assert.Equal(t, []string{"/etc/ntp.conf", "/etc/ntp.d/extra.conf"}, ntpsec.files)
	assert.Contains(t, ntpsec.settings, "server 192.0.2.20")
}

// Synthetic: two files including each other; no target showed this. Each is
// read once, and the load terminates.
func TestLoadNtpConfigIncludeCycle(t *testing.T) {
	cfg := loadNtp(t, map[string]string{
		"/etc/ntp.conf":     "includefile /etc/ntp.d/a.conf\nserver 192.0.2.1\n",
		"/etc/ntp.d/a.conf": "server 192.0.2.2\nincludefile /etc/ntp.conf\nincludefile /etc/ntp.d/a.conf\n",
	}, false)

	assert.Equal(t, []string{"/etc/ntp.conf", "/etc/ntp.d/a.conf"}, cfg.files)
	n := &mqlNtpConf{}
	servers, err := n.servers(llx.TArr2Raw(cfg.settings))
	require.NoError(t, err)
	assert.Equal(t, []any{"192.0.2.2", "192.0.2.1"}, servers)
}

// Synthetic: ntpd follows includes from the main file and five nested levels
// (MAXINCLUDELEVEL); no target showed this.
func TestLoadNtpConfigMaxIncludeLevel(t *testing.T) {
	files := map[string]string{
		"/etc/ntp.conf": "includefile /etc/ntp.d/1.conf\n",
	}
	for i := 1; i <= 6; i++ {
		files[fmt.Sprintf("/etc/ntp.d/%d.conf", i)] = fmt.Sprintf("server 192.0.2.%d\nincludefile /etc/ntp.d/%d.conf\n", i, i+1)
	}
	cfg := loadNtp(t, files, false)

	assert.Equal(t, []string{
		"/etc/ntp.conf",
		"/etc/ntp.d/1.conf",
		"/etc/ntp.d/2.conf",
		"/etc/ntp.d/3.conf",
		"/etc/ntp.d/4.conf",
		"/etc/ntp.d/5.conf",
	}, cfg.files)
	assert.NotContains(t, cfg.settings, "server 192.0.2.6")
}

// Synthetic: an included file that does not exist; no target showed this.
// ntpd logs it and goes on with the including file.
func TestLoadNtpConfigMissingInclude(t *testing.T) {
	cfg := loadNtp(t, map[string]string{
		"/etc/ntp.conf": "includefile /etc/ntp.d/missing.conf\nserver 192.0.2.1\n",
	}, false)

	assert.Equal(t, []string{"/etc/ntp.conf"}, cfg.files)
	assert.Equal(t, []string{"includefile /etc/ntp.d/missing.conf", "server 192.0.2.1"}, cfg.settings)
}

// Synthetic: no main file; no target showed this.
func TestLoadNtpConfigMissingMain(t *testing.T) {
	cfg := loadNtp(t, map[string]string{}, false)
	assert.Empty(t, cfg.files)
	assert.Empty(t, cfg.settings)
}

// Synthetic: tabs, trailing comments, a commented-out include and a quoted
// path; no target showed this.
func TestLoadNtpConfigIncludeCommentsAndWhitespace(t *testing.T) {
	cfg := loadNtp(t, map[string]string{
		"/etc/ntp.conf": "# includefile /etc/ntp.d/commented.conf\n" +
			"  includefile\t/etc/ntp.d/tab.conf   # local servers\r\n" +
			"INCLUDEFILE \"/etc/ntp d/quoted.conf\"\n" +
			"includefile\n",
		"/etc/ntp.d/commented.conf": "server 192.0.2.99\n",
		"/etc/ntp.d/tab.conf":       "\n   # only a comment\nserver 192.0.2.1 # first\n",
		"/etc/ntp d/quoted.conf":    "server 192.0.2.2\n",
	}, false)

	assert.Equal(t, []string{"/etc/ntp.conf", "/etc/ntp.d/tab.conf", "/etc/ntp d/quoted.conf"}, cfg.files)
	assert.Equal(t, []string{
		"includefile\t/etc/ntp.d/tab.conf",
		"server 192.0.2.1",
		"INCLUDEFILE \"/etc/ntp d/quoted.conf\"",
		"server 192.0.2.2",
		"includefile",
	}, cfg.settings)
}

// Synthetic: an included directory; no target showed this. NTPsec reads the
// .conf files in it, skipping hidden ones, and classic ntpd reads nothing.
func TestLoadNtpConfigIncludeDirectory(t *testing.T) {
	files := map[string]string{
		"/etc/ntp.conf":           "includefile /etc/ntp.d\n",
		"/etc/ntp.d/b.conf":       "server 192.0.2.2\n",
		"/etc/ntp.d/a.conf":       "server 192.0.2.1\n",
		"/etc/ntp.d/.hidden.conf": "server 192.0.2.97\n",
		"/etc/ntp.d/notes.txt":    "server 192.0.2.98\n",
	}

	ntpsec := loadNtp(t, files, true)
	// NTPsec includes the directory, then reads it again as the ntp.d
	// directory next to the main file: the files once, their settings twice.
	assert.Equal(t, []string{"/etc/ntp.conf", "/etc/ntp.d/b.conf", "/etc/ntp.d/a.conf"}, ntpsec.files)
	assert.Equal(t, []string{
		"includefile /etc/ntp.d",
		"server 192.0.2.2", "server 192.0.2.1",
		"server 192.0.2.2", "server 192.0.2.1",
	}, ntpsec.settings)

	classic := loadNtp(t, files, false)
	assert.Equal(t, []string{"/etc/ntp.conf"}, classic.files)
}

// Measured: Debian 12 ntpsec 1.2.2 (container, 2026-12-04). With
// `includefile ntp.d/rel.conf` and `includefile /etc/ntpsec/ntp.d` in
// /etc/ntpsec/ntp.conf, ntpd -d mobilized 192.0.2.53 (the relative include
// resolved against /etc/ntpsec, not /), ignored 192.0.2.53 from the directory's
// rel.conf as a duplicate, mobilized 192.0.2.61 from b.conf before 192.0.2.60
// from a.conf, then logged "parsing directory: /etc/ntpsec/ntp.d" and ignored
// the three servers again.
func TestLoadNtpConfigNtpsecMeasured(t *testing.T) {
	cfg, err := loadNtpConfig(chronyFs(t, map[string]string{
		"/etc/ntpsec/ntp.conf":       "includefile ntp.d/rel.conf\nincludefile /etc/ntpsec/ntp.d\n",
		"/etc/ntpsec/ntp.d/rel.conf": "server 192.0.2.53\n",
		"/etc/ntpsec/ntp.d/a.conf":   "server 192.0.2.60\n",
		"/etc/ntpsec/ntp.d/b.conf":   "server 192.0.2.61\n",
		"/ntpsec/ntp.d/rel.conf":     "server 192.0.2.54\n",
	}), "/etc/ntpsec/ntp.conf", true)
	require.NoError(t, err)

	servers := directiveValues(llx.TArr2Raw(cfg.settings), "server")
	assert.Equal(t, []any{
		"192.0.2.53",
		"192.0.2.53", "192.0.2.61", "192.0.2.60",
		"192.0.2.53", "192.0.2.61", "192.0.2.60",
	}, servers)
}

// Synthetic: NTPsec with no main file still reads its ntp.d directory; no
// target showed this.
func TestLoadNtpConfigNtpsecDirWithoutMain(t *testing.T) {
	cfg, err := loadNtpConfig(chronyFs(t, map[string]string{
		"/etc/ntpsec/ntp.d/a.conf": "server 192.0.2.60\n",
	}), "/etc/ntpsec/ntp.conf", true)
	require.NoError(t, err)
	assert.Equal(t, []string{"/etc/ntpsec/ntp.d/a.conf"}, cfg.files)
}

func TestNtpIsNtpsec(t *testing.T) {
	none := func(string) bool { return false }
	assert.True(t, ntpIsNtpsec("/etc/ntpsec/ntp.conf", none))
	assert.False(t, ntpIsNtpsec("/etc/ntp.conf", none))
	assert.True(t, ntpIsNtpsec("/etc/ntp.conf", func(p string) bool { return p == ntpsecDpkgList }))
}

// Synthetic: every file includes the next one three times, which triples the
// reads at each level; no target showed this. Uncapped, the five include
// levels parse 1+3+9+27+81+243 = 364 files. The walk stops at ntpMaxReads and
// keeps what it read.
func TestLoadNtpConfigReadCap(t *testing.T) {
	include := func(next int) string {
		return strings.Repeat(fmt.Sprintf("includefile /etc/ntp.d/%d.conf\n", next), 3)
	}
	files := map[string]string{
		"/etc/ntp.conf": "server 192.0.2.100\n" + include(1),
	}
	for i := 1; i <= 5; i++ {
		files[fmt.Sprintf("/etc/ntp.d/%d.conf", i)] = fmt.Sprintf("server 192.0.2.%d\n", i) + include(i+1)
	}

	cfg := loadNtp(t, files, false)
	assert.Equal(t, ntpMaxReads, cfg.reads)
	assert.True(t, cfg.capped)
	assert.Equal(t, "server 192.0.2.100", cfg.settings[0])
	assert.Len(t, cfg.files, 6)
}

// Synthetic: six included files of 900 KiB each; no target showed this.
// Four fit in ntpMaxTotalBytes, the fifth would pass it, so the walk stops
// there and keeps the settings already read.
func TestLoadNtpConfigTotalBytesBudget(t *testing.T) {
	padding := "#" + strings.Repeat("x", 900<<10) + "\n"
	files := map[string]string{"/etc/ntp.conf": ""}
	for i := 1; i <= 6; i++ {
		name := fmt.Sprintf("/etc/ntp.d/%d.conf", i)
		files["/etc/ntp.conf"] += "includefile " + name + "\n"
		files[name] = fmt.Sprintf("server 192.0.2.%d\n", i) + padding
	}

	cfg := loadNtp(t, files, false)
	assert.True(t, cfg.capped)
	assert.LessOrEqual(t, cfg.bytes, ntpMaxTotalBytes)
	assert.Equal(t, []string{
		"/etc/ntp.conf", "/etc/ntp.d/1.conf", "/etc/ntp.d/2.conf",
		"/etc/ntp.d/3.conf", "/etc/ntp.d/4.conf",
	}, cfg.files)
	servers := directiveValues(llx.TArr2Raw(cfg.settings), "server")
	assert.Equal(t, []any{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"}, servers)
}

// ntpModeFs reports the given modes for paths and records which files are
// opened, to stand in for FIFOs and devices.
type ntpModeFs struct {
	afero.Fs
	modes  map[string]fs.FileMode
	opened []string
}

type ntpModeInfo struct {
	fs.FileInfo
	mode fs.FileMode
}

func (i ntpModeInfo) Mode() fs.FileMode { return i.mode }

func (m *ntpModeFs) Stat(name string) (fs.FileInfo, error) {
	fi, err := m.Fs.Stat(name)
	if mode, ok := m.modes[name]; ok && err == nil {
		return ntpModeInfo{FileInfo: fi, mode: mode}, nil
	}
	return fi, err
}

func (m *ntpModeFs) Open(name string) (afero.File, error) {
	m.opened = append(m.opened, name)
	return m.Fs.Open(name)
}

// Synthetic: a FIFO and a device named by includefile; no target showed this.
// Neither is opened, and the including file is still parsed.
func TestLoadNtpConfigSkipsNonRegularFile(t *testing.T) {
	mfs := &ntpModeFs{
		Fs: chronyFs(t, map[string]string{
			"/etc/ntp.conf":        "includefile /etc/ntp.d/fifo.conf\nincludefile /dev/zero\nserver 192.0.2.1\n",
			"/etc/ntp.d/fifo.conf": "server 192.0.2.98\n",
			"/dev/zero":            "server 192.0.2.99\n",
		}).Fs,
		modes: map[string]fs.FileMode{
			"/etc/ntp.d/fifo.conf": fs.ModeNamedPipe | 0o600,
			"/dev/zero":            fs.ModeDevice | fs.ModeCharDevice | 0o666,
		},
	}

	cfg, err := loadNtpConfig(&afero.Afero{Fs: mfs}, "/etc/ntp.conf", false)
	require.NoError(t, err)
	assert.Equal(t, []string{"/etc/ntp.conf"}, mfs.opened)
	assert.Equal(t, []string{"/etc/ntp.conf"}, cfg.files)
	assert.Equal(t, []string{"includefile /etc/ntp.d/fifo.conf", "includefile /dev/zero", "server 192.0.2.1"}, cfg.settings)
}

// Synthetic: an included file over ntpMaxFileSize is skipped; no target showed
// this.
func TestLoadNtpConfigSkipsLargeFile(t *testing.T) {
	big := "server 192.0.2.9\n" + strings.Repeat("#", ntpMaxFileSize)
	cfg := loadNtp(t, map[string]string{
		"/etc/ntp.conf":       "includefile /etc/ntp.d/big.conf\nserver 192.0.2.1\n",
		"/etc/ntp.d/big.conf": big,
	}, false)
	assert.Equal(t, []string{"/etc/ntp.conf"}, cfg.files)
	assert.NotContains(t, cfg.settings, "server 192.0.2.9")
}
