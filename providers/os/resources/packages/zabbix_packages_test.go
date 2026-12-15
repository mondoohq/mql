// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bytes"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// The marker bytes below are copied from the official Zabbix 7.0.9 images
// (linux/amd64, pulled 2026-12-15): the bytes around the version marker were
// read with a byte search outside the code under test, and each occurs exactly
// once in its binary. The binaries themselves are 0.7 to 18 MB, so a fixture
// is the measured marker inside synthetic padding.
var (
	// Measured: zabbix/zabbix-server-pgsql:alpine-7.0.9, /usr/sbin/zabbix_server.
	zabbixServerBytes = []byte("\x00async_http.c\x00https://\x00http://\x00Zabbix 7.0.9\x00HTTP,HTTPS\x00events.c\x00")
	// Measured: zabbix/zabbix-proxy-sqlite3:ubuntu-7.0.9, /usr/sbin/zabbix_proxy.
	zabbixProxyBytes = []byte("\x00async_http.c\x00https://\x00http://\x00Zabbix 7.0.9\x00HTTP,HTTPS\x00In %s() t")
	// Measured: zabbix/zabbix-agent:alpine-7.0.9, /usr/sbin/zabbix_agentd.
	zabbixAgentdBytes = []byte("lu %lu %lu\x00swap.c\x00pages\x00http.c\x00Zabbix 7.0.9\x00Cannot set cURL opti")
	// Measured: zabbix/zabbix-agent2:alpine-7.0.9, /usr/sbin/zabbix_agent2.
	zabbixAgent2Bytes = []byte("ef944f494/plugin/types.go\x00/tmp/zabbix-7.0.9/src/go/pkg/version/version.go\x00/tmp/zabbix-7.0.9/sr")
	// Measured: zabbix/zabbix-web-service:alpine-7.0.9, /usr/sbin/zabbix_web_service.
	zabbixWebServiceBytes = []byte("/os/signal/signal_unix.go\x00/tmp/zabbix-7.0.9/src/go/pkg/version/version.go\x00/root/go/pkg/mod/gol")
	// Measured: zabbix/zabbix-web-nginx-pgsql:alpine-7.0.9,
	// /usr/share/zabbix/include/defines.inc.php lines 16-18 (tabs as in the file).
	zabbixDefinesPHP = "<?php\n\ndefine('ZABBIX_VERSION',\t\t'7.0.9');\ndefine('ZABBIX_API_VERSION',\t'7.0.9');\ndefine('ZABBIX_EXPORT_VERSION',\t'7.0');\n"
)

// padded places marker at offset inside size bytes of filler, so the search
// has to cross chunks to find it.
func padded(marker []byte, offset, size int) string {
	b := bytes.Repeat([]byte{0x90}, size)
	copy(b[offset:], marker)
	return string(b)
}

type zabbixTestConn struct {
	shared.Connection
	fs   afero.Fs
	caps shared.Capabilities
}

func (c *zabbixTestConn) FileSystem() afero.Fs              { return c.fs }
func (c *zabbixTestConn) Capabilities() shared.Capabilities { return c.caps }

var zabbixTestPlatform = &inventory.Platform{Name: "alpine", Family: []string{"linux", "unix", "os"}, Arch: "x86_64"}

func listZabbix(t *testing.T, files map[string]string, others ...OperatingSystemPkgManager) []Package {
	t.Helper()
	conn := &zabbixTestConn{fs: newOracleFs(t, files), caps: shared.Capability_File}
	pm := resolveZabbixPkgManager(conn, zabbixTestPlatform, others)
	if pm == nil {
		return nil
	}
	pkgs, err := pm.List()
	require.NoError(t, err)
	return pkgs
}

func TestZabbixSourceBuiltComponents(t *testing.T) {
	cases := []struct {
		name, path, content, purl, arch string
	}{
		{"server", "/usr/sbin/zabbix_server", padded(zabbixServerBytes, 200_000, 300_000), "pkg:generic/zabbix/server@7.0.9", "x86_64"},
		{"proxy", "/usr/sbin/zabbix_proxy", padded(zabbixProxyBytes, 100, 1_000), "pkg:generic/zabbix/proxy@7.0.9", "x86_64"},
		{"agent", "/usr/sbin/zabbix_agentd", padded(zabbixAgentdBytes, 0, len(zabbixAgentdBytes)), "pkg:generic/zabbix/agent@7.0.9", "x86_64"},
		{"agent2", "/usr/sbin/zabbix_agent2", padded(zabbixAgent2Bytes, 70_000, 140_000), "pkg:generic/zabbix/agent2@7.0.9", "x86_64"},
		{"web-service", "/usr/sbin/zabbix_web_service", padded(zabbixWebServiceBytes, 5, 200), "pkg:generic/zabbix/web-service@7.0.9", "x86_64"},
		{"frontend", "/usr/share/zabbix/include/defines.inc.php", zabbixDefinesPHP, "pkg:generic/zabbix/frontend@7.0.9", ""},
		// Synthetic: `make install` with the default prefix; no image showed this.
		{"server", "/usr/local/sbin/zabbix_server", padded(zabbixServerBytes, 10, 100), "pkg:generic/zabbix/server@7.0.9", "x86_64"},
		// Synthetic: the frontend in its ui directory, as later package layouts place it.
		{"frontend", "/usr/share/zabbix/ui/include/defines.inc.php", zabbixDefinesPHP, "pkg:generic/zabbix/frontend@7.0.9", ""},
	}
	for _, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			pkgs := listZabbix(t, map[string]string{tc.path: tc.content})
			require.Len(t, pkgs, 1)
			p := pkgs[0]
			assert.Equal(t, tc.name, p.Name)
			assert.Equal(t, "7.0.9", p.Version)
			assert.Equal(t, tc.purl, p.PUrl)
			assert.Equal(t, tc.arch, p.Arch)
			assert.Equal(t, ZabbixPkgFormat, p.Format)
			assert.Equal(t, []FileRecord{{Path: tc.path}}, p.Files)
			require.NotNil(t, p.source)
			assert.Equal(t, ChannelDirect, p.source.Channel)
		})
	}
}

func TestZabbixNoComponents(t *testing.T) {
	// Synthetic: a Linux host without Zabbix gets no manager at all.
	assert.Nil(t, resolveZabbixPkgManager(&zabbixTestConn{fs: afero.NewMemMapFs()}, zabbixTestPlatform, nil))
	// Synthetic: not Linux.
	conn := &zabbixTestConn{fs: newOracleFs(t, map[string]string{"/usr/sbin/zabbix_server": string(zabbixServerBytes)})}
	assert.Nil(t, resolveZabbixPkgManager(conn, &inventory.Platform{Name: "freebsd", Family: []string{"bsd", "unix", "os"}}, nil))
}

func TestZabbixUnreadableVersionIsSkipped(t *testing.T) {
	// Synthetic: no marker, a marker that is not a release version, a marker
	// not NUL-terminated, and a Go binary built with -trimpath; no image
	// showed these.
	pkgs := listZabbix(t, map[string]string{
		"/usr/sbin/zabbix_server":                   padded([]byte("\x00Zabbix \x00"), 10, 100),
		"/usr/sbin/zabbix_proxy":                    padded([]byte("\x00Zabbix 7.0\x00"), 10, 100),
		"/usr/sbin/zabbix_agentd":                   padded([]byte("\x00Zabbix 7.0.9 (patched)\x00"), 10, 100),
		"/usr/sbin/zabbix_agent2":                   padded([]byte("\x00golang.zabbix.com/agent2/pkg/version/version.go\x00"), 10, 100),
		"/usr/share/zabbix/include/defines.inc.php": "define('ZABBIX_VERSION', '7.0.x');\n",
	})
	assert.Empty(t, pkgs)
}

func TestZabbixPreReleaseVersion(t *testing.T) {
	// Synthetic: a release candidate, spelled the way Zabbix tags them.
	pkgs := listZabbix(t, map[string]string{
		"/usr/sbin/zabbix_server": padded([]byte("\x00Zabbix 7.4.0rc2\x00"), 10, 100),
		"/usr/sbin/zabbix_agent2": padded([]byte("/tmp/zabbix-7.4.0rc2/src/go/pkg/version/version.go\x00"), 10, 100),
	})
	require.Len(t, pkgs, 2)
	assert.Equal(t, "pkg:generic/zabbix/server@7.4.0rc2", pkgs[0].PUrl)
	assert.Equal(t, "pkg:generic/zabbix/agent2@7.4.0rc2", pkgs[1].PUrl)
}

func TestScanZabbixMarkerAcrossChunks(t *testing.T) {
	// Synthetic: the marker straddles every possible chunk boundary, and the
	// reader returns one byte at a time.
	for _, off := range []int{zabbixScanChunk - 5, zabbixScanChunk - 1, zabbixScanChunk, 2*zabbixScanChunk + zabbixScanOverlap - 10} {
		data := padded(zabbixServerBytes, off, off+len(zabbixServerBytes)+3)
		assert.Equal(t, "7.0.9", scanZabbixMarker(strings.NewReader(data), zabbixCMarker), "offset %d", off)
		assert.Equal(t, "7.0.9", scanZabbixMarker(iotest.OneByteReader(strings.NewReader(data)), zabbixCMarker), "offset %d, one byte reads", off)
	}
}

func TestZabbixOwnedByDpkg(t *testing.T) {
	// Measured: ubuntu:24.04 with zabbix-server-pgsql 7.0 from repo.zabbix.com;
	// dpkg lists the binary as /usr/sbin/zabbix_server in
	// /var/lib/dpkg/info/zabbix-server-pgsql.list.
	files := map[string]string{
		"/usr/sbin/zabbix_server":                         string(zabbixServerBytes),
		"/var/lib/dpkg/info/zabbix-server-pgsql.list":     "/.\n/usr\n/usr/sbin\n/usr/sbin/zabbix_server\n",
		"/var/lib/dpkg/info/libc6:amd64.list":             "/.\n/usr/lib/x86_64-linux-gnu/libc.so.6\n",
		"/usr/sbin/zabbix_proxy":                          string(zabbixProxyBytes),
		"/var/lib/dpkg/info/zabbix-proxy-sqlite3.md5sums": "",
	}
	conn := &zabbixTestConn{fs: newOracleFs(t, files), caps: shared.Capability_File}
	deb := &DebPkgManager{conn: conn, platform: zabbixTestPlatform}
	pkgs := listZabbix(t, files, deb)
	// The server belongs to the deb; the proxy is in no .list and is reported.
	require.Len(t, pkgs, 1)
	assert.Equal(t, "proxy", pkgs[0].Name)
}

func TestZabbixOwnedByDpkgMergedUsr(t *testing.T) {
	// Synthetic: an older package lists /sbin, the file is found at /usr/sbin.
	files := map[string]string{
		"/usr/sbin/zabbix_agentd":              string(zabbixAgentdBytes),
		"/var/lib/dpkg/info/zabbix-agent.list": "/sbin/zabbix_agentd\n",
	}
	conn := &zabbixTestConn{fs: newOracleFs(t, files), caps: shared.Capability_File}
	assert.Empty(t, listZabbix(t, files, &DebPkgManager{conn: conn}))
}

func TestZabbixOwnedByApk(t *testing.T) {
	// Synthetic layout of the apk database (P:, F:, R: records), with Alpine's
	// zabbix package owning the server binary.
	files := map[string]string{
		"/usr/sbin/zabbix_server": string(zabbixServerBytes),
		"/usr/sbin/zabbix_agentd": string(zabbixAgentdBytes),
		ApkDbInstalled: "P:musl\nV:1.2.5-r0\nF:lib\nR:ld-musl-x86_64.so.1\n\n" +
			"P:zabbix\nV:7.0.9-r0\nF:usr/sbin\nR:zabbix_server\n\n",
	}
	conn := &zabbixTestConn{fs: newOracleFs(t, files), caps: shared.Capability_File}
	pkgs := listZabbix(t, files, &AlpinePkgManager{conn: conn, platform: zabbixTestPlatform})
	require.Len(t, pkgs, 1)
	assert.Equal(t, "agent", pkgs[0].Name)
}

// namedPkgManager lists fixed packages and cannot resolve file ownership.
type namedPkgManager struct {
	OperatingSystemPkgManager
	names []string
}

func (m *namedPkgManager) Name() string { return "test" }
func (m *namedPkgManager) List() ([]Package, error) {
	var out []Package
	for _, n := range m.names {
		out = append(out, Package{Name: n})
	}
	return out, nil
}

func TestZabbixOwnedByName(t *testing.T) {
	// Synthetic: a package manager that can neither be read by path nor run
	// (an rpm image), listing Zabbix package names.
	files := map[string]string{
		"/usr/sbin/zabbix_server":                   string(zabbixServerBytes),
		"/usr/sbin/zabbix_agent2":                   string(zabbixAgent2Bytes),
		"/usr/sbin/zabbix_web_service":              string(zabbixWebServiceBytes),
		"/usr/sbin/zabbix_agentd":                   string(zabbixAgentdBytes),
		"/usr/share/zabbix/include/defines.inc.php": zabbixDefinesPHP,
	}
	pm := &namedPkgManager{names: []string{"zabbix-server-pgsql", "zabbix-web-pgsql", "zabbix-agent2", "bash"}}
	pkgs := listZabbix(t, files, pm)
	var names []string
	for _, p := range pkgs {
		names = append(names, p.Name)
	}
	// zabbix-agent2 does not own zabbix_agentd, nor zabbix-web-* the web service.
	assert.ElementsMatch(t, []string{"agent", "web-service"}, names)
}

func TestZabbixOwnerNames(t *testing.T) {
	byName := map[string]*zabbixComponent{}
	for i := range zabbixComponents {
		byName[zabbixComponents[i].name] = &zabbixComponents[i]
	}
	// Measured: zabbix-server-pgsql, zabbix-proxy-sqlite3, zabbix-agent,
	// zabbix-agent2, zabbix-web-service and zabbix-frontend-php are the
	// repo.zabbix.com 7.0 debs installed on ubuntu:24.04 (2026-12-15), each
	// owning its component file per dpkg -S. Synthetic: the other names follow
	// the same scheme for the other database backends and the rpm frontend.
	owns := map[string][]string{
		"server":      {"zabbix-server-pgsql", "zabbix-server-mysql", "zabbix-server-postgresql"},
		"proxy":       {"zabbix-proxy-sqlite3", "zabbix-proxy-pgsql", "zabbix-proxy-mysql"},
		"agent":       {"zabbix-agent"},
		"agent2":      {"zabbix-agent2"},
		"web-service": {"zabbix-web-service"},
		"frontend":    {"zabbix-frontend-php", "zabbix-web", "zabbix-web-pgsql", "zabbix-web-mysql"},
	}
	for comp, names := range owns {
		for _, n := range names {
			for other, c := range byName {
				assert.Equal(t, other == comp, c.ownerName(n), "%s owns %s", n, other)
			}
		}
	}
	// Synthetic: unrelated names.
	for _, n := range []string{"zabbix", "zabbix-release", "zabbix-sql-scripts", "zabbix-selinux-policy", "pyzabbix-server"} {
		for _, c := range byName {
			assert.False(t, c.ownerName(n), "%s owns %s", n, c.name)
		}
	}
}
