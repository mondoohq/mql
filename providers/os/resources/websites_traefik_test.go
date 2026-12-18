// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/traefik"
)

// readTraefikTestdata reads a file of the measured Traefik host from
// traefik/testdata.
func readTraefikTestdata(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("traefik", "testdata", name))
	require.NoError(t, err)
	return string(data)
}

// Measured: traefik:v3 (3.8.0) in a container, 2026-12-03, started as
// `traefik --configFile=/opt/traefik/static.yml`, its file provider reading
// /opt/traefik/dynamic; the expected rows are what the live scan inside the
// container returned. Every TCP entry point is a listener: the redirect on
// :80 serves only the redirect, the insecure API adds the dashboard on :8080,
// shop-api's host-and-path rule names shop without taking its `/`, a
// router without entryPoints is on every entry point but traefik, and
// tls.toml in a subdirectory of the provider's directory is read. Fails if
// the static file named by --configFile is not read, the redirect or the
// dashboard listener is misread, or any router lands on the wrong listener.
func TestWebsitesTraefikConfigFile(t *testing.T) {
	runtime, _ := mockRuntime(t, debianPlatform, map[string]string{
		"/usr/local/bin/traefik":            "",
		"/opt/traefik/static.yml":           readTraefikTestdata(t, "static.yml"),
		"/opt/traefik/dynamic/routers.yml":  readTraefikTestdata(t, "routers.yml"),
		"/opt/traefik/dynamic/sub/tls.toml": readTraefikTestdata(t, "tls.toml"),
		"/opt/traefik/acme.json":            readTraefikTestdata(t, "acme-without-keys.json"),
		"/proc/1/cmdline":                   "traefik\x00--configFile=/opt/traefik/static.yml\x00",
		"/proc/1/stat":                      "1 (traefik) S 0 1",
		"/proc/1/environ":                   "HOSTNAME=226b2e1cc79e\x00SHLVL=1\x00HOME=/root\x00PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\x00PWD=/\x00",
	}, map[string]string{
		"pgrep -lx 'nginx|httpd|apache2|haproxy|traefik'": "1 traefik\n",
		"pgrep -x 'traefik'":                              "1\n",
	})
	static, routers := "/opt/traefik/static.yml", "/opt/traefik/dynamic/routers.yml"
	src := []any{"traefik"}
	assert.Equal(t, []siteRow{
		{name: "all.example.com", address: "127.0.0.1", port: 8081, sources: src, file: routers, proxyTarget: "shop"},
		{name: "", address: "127.0.0.1", port: 8081, sources: src, file: routers, proxyTarget: "shop-api", isDefault: true},
		{name: "", address: "*", port: 8080, sources: src, file: static, proxyTarget: "dashboard@internal", isDefault: true},
		{name: "", address: "*", port: 80, sources: src, file: static, isDefault: true},
		{name: "shop.example.com", address: "*", port: 443, tls: true, sources: src, file: routers, proxyTarget: "shop"},
		{name: "www.shop.example.com", address: "*", port: 443, tls: true, sources: src, file: routers, proxyTarget: "shop"},
		{name: `~^[a-z]+\.apps\.example\.com$`, address: "*", port: 443, tls: true, sources: src, file: routers, proxyTarget: "shop"},
		{name: "acme.example.com", address: "*", port: 443, tls: true, sources: src, file: routers, proxyTarget: "shop"},
		{name: "all.example.com", address: "*", port: 443, tls: true, sources: src, file: routers, proxyTarget: "shop"},
	}, listWebsites(t, runtime))
}

// Synthetic: no target showed these. An installed Traefik that nothing
// starts and that has no configuration file serves nothing, and neither does
// one whose --configFile is not on the scanned filesystem. Fails if the
// built-in default entry point is reported for either.
func TestWebsitesTraefikWithoutConfiguration(t *testing.T) {
	runtime, _ := mockRuntime(t, debianPlatform, map[string]string{"/usr/local/bin/traefik": ""}, nil)
	assert.Empty(t, listWebsites(t, runtime))

	runtime, _ = mockRuntime(t, debianPlatform, map[string]string{
		"/proc/7/cmdline": "/usr/local/bin/traefik\x00--configFile=/etc/elsewhere/traefik.yml\x00",
		"/proc/7/stat":    "7 (traefik) S 1 7",
	}, map[string]string{
		"pgrep -lx 'nginx|httpd|apache2|haproxy|traefik'": "7 traefik\n",
		"pgrep -x 'traefik'":                              "7\n",
	})
	assert.Empty(t, listWebsites(t, runtime))
}

// Measured: traefik:v3 (3.8.0), 2026-12-03, three containers each given an
// entry point in /etc/traefik/traefik.yml, one in a flag and one in a
// TRAEFIK_ variable, then the flag and the variable, then the variable
// alone: /api/entrypoints listed only the file's, then only the flag's, then
// the variable's. Synthetic: the rest. Fails if the sources are merged or
// their order changes.
func TestTraefikStaticConfig(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.WriteFile("/etc/traefik/traefik.yml", []byte("entryPoints:\n  fromfile:\n    address: \":9999\"\n"), 0o644))
	env := map[string]string{"TRAEFIK_ENTRYPOINTS_FROMENV_ADDRESS": ":7777"}
	flags := []string{"--entryPoints.fromflag.address=:8888"}

	keys, file, err := traefikStaticConfig(afs, traefikStart{args: flags, env: env})
	require.NoError(t, err)
	assert.Equal(t, "/etc/traefik/traefik.yml", file)
	assert.Equal(t, traefik.Keys{"entrypoints.fromfile.address": ":9999"}, keys)

	empty := &afero.Afero{Fs: afero.NewMemMapFs()}
	keys, file, err = traefikStaticConfig(empty, traefikStart{args: flags, env: env})
	require.NoError(t, err)
	assert.Equal(t, "", file)
	assert.Equal(t, traefik.Keys{"entrypoints.fromflag.address": ":8888"}, keys)

	keys, file, err = traefikStaticConfig(empty, traefikStart{env: env})
	require.NoError(t, err)
	assert.Equal(t, "", file)
	assert.Equal(t, traefik.Keys{"entrypoints.fromenv.address": ":7777"}, keys)

	// --configFile resolves against the working directory and wins over the
	// places Traefik looks.
	require.NoError(t, afs.WriteFile("/srv/app/conf/traefik.toml", []byte("[api]\ninsecure = true\n"), 0o644))
	keys, file, err = traefikStaticConfig(afs, traefikStart{args: []string{"--configFile", "conf/traefik.toml"}, dir: "/srv/app"})
	require.NoError(t, err)
	assert.Equal(t, "/srv/app/conf/traefik.toml", file)
	assert.Equal(t, traefik.Keys{"api.insecure": "true"}, keys)

	_, file, err = traefikStaticConfig(afs, traefikStart{args: []string{"--configFile=/missing.yml"}})
	assert.ErrorIs(t, err, errTraefikConfigNotFound)
	assert.Equal(t, "/missing.yml", file)

	// Measured: traefik:v3 (3.8.0), 2026-12-03. Without XDG_CONFIG_HOME it
	// loaded /traefik.yml, and with XDG_CONFIG_HOME=cfg and the working
	// directory /tmp it loaded /tmp/cfg/traefik.yml.
	xdg := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, xdg.WriteFile("/traefik.yml", []byte("log:\n  level: ROOT\n"), 0o644))
	_, file, err = traefikStaticConfig(xdg, traefikStart{env: map[string]string{"HOME": "/root"}})
	require.NoError(t, err)
	assert.Equal(t, "/traefik.yml", file)
	require.NoError(t, xdg.WriteFile("/tmp/cfg/traefik.yml", []byte("log:\n  level: XDG\n"), 0o644))
	_, file, err = traefikStaticConfig(xdg, traefikStart{env: map[string]string{"XDG_CONFIG_HOME": "cfg"}, dir: "/tmp"})
	require.NoError(t, err)
	assert.Equal(t, "/tmp/cfg/traefik.yml", file)

	// Synthetic: $HOME/.config/traefik.yml; a relative ./traefik.yml
	// resolves against the working directory.
	home := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, home.WriteFile("/home/edge/.config/traefik.yaml", []byte("log:\n  level: INFO\n"), 0o644))
	require.NoError(t, home.WriteFile("/work/traefik.yml", []byte("log:\n  level: DEBUG\n"), 0o644))
	keys, file, err = traefikStaticConfig(home, traefikStart{env: map[string]string{"HOME": "/home/edge"}, dir: "/work"})
	require.NoError(t, err)
	assert.Equal(t, "/home/edge/.config/traefik.yaml", file)
	assert.Equal(t, traefik.Keys{"log.level": "INFO"}, keys)
	keys, file, err = traefikStaticConfig(home, traefikStart{dir: "/work"})
	require.NoError(t, err)
	assert.Equal(t, "/work/traefik.yml", file)
	assert.Equal(t, traefik.Keys{"log.level": "DEBUG"}, keys)

	require.NoError(t, afs.WriteFile("/broken.yml", []byte("entryPoints: [unclosed\n"), 0o644))
	_, file, err = traefikStaticConfig(afs, traefikStart{args: []string{"--configFile=/broken.yml"}})
	assert.Error(t, err)
	assert.Equal(t, "/broken.yml", file)
}

// Measured: on the measured host the file provider's directory held
// routers.yml and sub/tls.toml, and the certificates of tls.toml were
// served. Synthetic: other extensions are skipped, and filename wins over
// directory.
func TestTraefikDynamicFiles(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	for _, p := range []string{
		"/opt/traefik/dynamic/routers.yml",
		"/opt/traefik/dynamic/sub/tls.toml",
		"/opt/traefik/dynamic/sub/deeper/more.YAML",
		"/opt/traefik/dynamic/README.md",
		"/opt/traefik/dynamic/routers.yml.bak",
	} {
		require.NoError(t, afs.WriteFile(p, nil, 0o644))
	}
	assert.Equal(t, []string{
		"/opt/traefik/dynamic/routers.yml",
		"/opt/traefik/dynamic/sub/deeper/more.YAML",
		"/opt/traefik/dynamic/sub/tls.toml",
	}, traefikDynamicFiles(afs, traefik.Static{FileDirectory: "/opt/traefik/dynamic"}, traefikStart{}))
	assert.Equal(t, []string{"/srv/dynamic.yml"},
		traefikDynamicFiles(afs, traefik.Static{FileFilename: "dynamic.yml", FileDirectory: "/opt/traefik/dynamic"}, traefikStart{dir: "/srv"}))
	assert.Nil(t, traefikDynamicFiles(afs, traefik.Static{}, traefikStart{}))
	assert.Nil(t, traefikDynamicFiles(afs, traefik.Static{FileDirectory: "/missing"}, traefikStart{}))
}

type traefikRow struct {
	name      string
	port      int64
	tls       bool
	target    string
	file      string
	isDefault bool
}

func traefikRows(entries []websiteEntry) []traefikRow {
	rows := []traefikRow{}
	for _, e := range entries {
		rows = append(rows, traefikRow{e.name, e.port, e.tls, e.proxyTarget, e.file, e.isDefault})
	}
	return rows
}

// Synthetic: no target showed these. The highest-priority host-only router
// decides a name's `/`; a name only a host-and-path router claims gets the
// target of the router for every host; a router with a rule that cannot be
// read and a negated rule claim nothing; an entry point without routers is
// one site from the static file; TLS on the router makes its site TLS.
func TestTraefikWebsiteEntries(t *testing.T) {
	static := traefik.Static{EntryPoints: []traefik.EntryPoint{
		{Name: "idle", Port: 8000},
		{Name: "web", Port: 80},
	}}
	routers := []traefik.Router{
		{Name: "low", Rule: "Host(`a.example.com`)", EntryPoints: []string{"web"}, Service: "low", Priority: 10, File: "/low.yml"},
		{Name: "high", Rule: "Host(`a.example.com`)", EntryPoints: []string{"web"}, Service: "high", Priority: 20, File: "/high.yml", TLS: true},
		{Name: "api", Rule: "Host(`b.example.com`) && PathPrefix(`/api`)", EntryPoints: []string{"web"}, Service: "api", Priority: 30, File: "/api.yml"},
		{Name: "catchall", Rule: "PathPrefix(`/`)", EntryPoints: []string{"web"}, Service: "catchall", Priority: 1, File: "/all.yml"},
		{Name: "broken", Rule: "Host(`c.example.com`", EntryPoints: []string{"web"}, Service: "broken", Priority: 99},
		{Name: "not", Rule: "!Host(`d.example.com`)", EntryPoints: []string{"web"}, Service: "not", Priority: 98},
	}
	assert.Equal(t, []traefikRow{
		{"", 8000, false, "", "/static.yml", true},
		{"b.example.com", 80, false, "catchall", "/api.yml", false},
		{"a.example.com", 80, true, "high", "/high.yml", false},
		{"", 80, false, "catchall", "/all.yml", true},
	}, traefikRows(traefikWebsiteEntries(static, routers, "/static.yml", nil)))

	// Without a router for every host, a name only a path router claims has
	// no target for `/`.
	assert.Equal(t, []traefikRow{
		{"", 8000, false, "", "/static.yml", true},
		{"b.example.com", 80, false, "", "/api.yml", false},
	}, traefikRows(traefikWebsiteEntries(static, routers[2:3], "/static.yml", nil)))
}

// Measured: the measured host's acme.json, its private keys removed, holds
// one certificate for acme.example.com from the resolver le, and that
// certificate was presented for acme.example.com. Synthetic: the rest.
// Fails if a stored certificate is lost, its names are misread, or a
// resolver's order changes.
func TestParseTraefikACMEStore(t *testing.T) {
	certs := parseTraefikACMEStore([]byte(readTraefikTestdata(t, "acme-without-keys.json")))
	require.Len(t, certs, 1)
	assert.Equal(t, []string{"acme.example.com"}, certs[0].names)
	assert.Equal(t, []string{"acme.example.com"}, certificateServerNames([]byte(certs[0].pem)))

	pemA, pemB := "LS0tLS1CRUdJTiBBLS0tLS0K", "LS0tLS1CRUdJTiBCLS0tLS0K" // "-----BEGIN A-----\n", "-----BEGIN B-----\n"
	certs = parseTraefikACMEStore([]byte(`{
		"zeta": {"Certificates": [{"domain": {"main": "Z.example.com", "sans": ["z.example.com", "www.z.example.com."]}, "certificate": "` + pemB + `"}]},
		"alpha": {"Certificates": [
			{"domain": {"main": "a.example.com"}, "certificate": "` + pemA + `"},
			{"domain": {"main": "bad.example.com"}, "certificate": "%%%"},
			{"domain": {"main": "empty.example.com"}, "certificate": ""}
		]},
		"none": null,
		"nocerts": {"Account": {}, "Certificates": null}
	}`))
	assert.Equal(t, []traefikACMECertificate{
		{names: []string{"a.example.com"}, pem: "-----BEGIN A-----\n"},
		{names: []string{"z.example.com", "www.z.example.com"}, pem: "-----BEGIN B-----\n"},
	}, certs)

	assert.Nil(t, parseTraefikACMEStore([]byte("not json")))
	assert.Nil(t, parseTraefikACMEStore([]byte("{}")))
}

// Measured: from a container sharing the host's pid namespace, /proc/1/ns/mnt
// read mnt:[4026531832] and the two Traefik processes, each in its own
// container, mnt:[4026533098] and mnt:[4026533235]. Synthetic: a process in
// the host's namespace, and namespaces that cannot be read.
func TestSameMountNamespace(t *testing.T) {
	root := t.TempDir()
	for pid, ns := range map[string]string{"1": "mnt:[4026531832]", "50227": "mnt:[4026533098]", "812": "mnt:[4026531832]"} {
		dir := filepath.Join(root, "proc", pid, "ns")
		require.NoError(t, os.MkdirAll(dir, 0o755))
		require.NoError(t, os.Symlink(ns, filepath.Join(dir, "mnt")))
	}
	afs := &afero.Afero{Fs: afero.NewBasePathFs(afero.NewOsFs(), root)}
	assert.False(t, sameMountNamespace(afs, 50227))
	assert.True(t, sameMountNamespace(afs, 812))
	assert.True(t, sameMountNamespace(afs, 999))
	assert.True(t, sameMountNamespace(afs, 0))
	assert.True(t, sameMountNamespace(&afero.Afero{Fs: afero.NewMemMapFs()}, 50227))
}

func TestTraefikStartResolve(t *testing.T) {
	// Synthetic: a process on the scanned system resolves against its
	// working directory; contained processes are TestTraefikStartInRoot.
	h := traefikStart{pid: 812, dir: "/srv/traefik"}
	assert.Equal(t, "/config", h.resolve("/config"))
	assert.Equal(t, "/srv/traefik/acme.json", h.resolve("acme.json"))
	assert.Equal(t, "/acme.json", traefikStart{}.resolve("acme.json"))
	assert.Empty(t, h.resolve(""))
	// A contained process without a filesystem that reads links resolves
	// nothing rather than a path outside its root.
	assert.Empty(t, traefikStart{pid: 4920, contained: true}.resolve("/config"))
}

// containedFS lays out /proc/42/root as a container's filesystem below a
// temporary directory, with the links a container could plant to read the
// scanning host's files.
func containedFS(t *testing.T) *afero.Afero {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need privileges on windows")
	}
	base := t.TempDir()
	root := filepath.Join(base, "proc", "42", "root")
	for _, d := range []string{"config", "etc", "srv/data", "app"} {
		require.NoError(t, os.MkdirAll(filepath.Join(root, d), 0o755))
	}
	require.NoError(t, os.WriteFile(filepath.Join(root, "config", "services.yml"), []byte("http: {}\n"), 0o644))
	for link, target := range map[string]string{
		"config/escape.yml": "/etc/shadow",
		"config/rel.yml":    "../../../../../etc/passwd",
		"config/loop-a":     "loop-b",
		"config/loop-b":     "loop-a",
		"data":              "/srv/data",
	} {
		require.NoError(t, os.Symlink(target, filepath.Join(root, link)))
	}
	return &afero.Afero{Fs: afero.NewBasePathFs(afero.NewOsFs(), base)}
}

func TestTraefikStartInRoot(t *testing.T) {
	// Synthetic: no target showed these links; each one would make a root
	// scanner on the host read the host's files if followed by the kernel.
	afs := containedFS(t)
	c := traefikStart{pid: 42, contained: true, afs: afs, dir: "/app"}

	for _, tc := range []struct{ in, want string }{
		{"/config/services.yml", "/proc/42/root/config/services.yml"},
		{"/config/escape.yml", "/proc/42/root/etc/shadow"},
		{"/config/rel.yml", "/proc/42/root/etc/passwd"},
		{"/../../../etc/hosts", "/proc/42/root/etc/hosts"},
		{"/data/x.yml", "/proc/42/root/srv/data/x.yml"},
		{"/nope/../../x", "/proc/42/root/x"},
		{"/nope/../config/escape.yml", "/proc/42/root/etc/shadow"},
		{"/nope/deeper/../../config/rel.yml", "/proc/42/root/etc/passwd"},
		{"/nope/x.yml", "/proc/42/root/nope/x.yml"},
		{"/config/loop-a", ""},
		{"acme.json", "/proc/42/root/app/acme.json"},
		{"../../../acme.json", "/proc/42/root/acme.json"},
		{"/", "/proc/42/root"},
	} {
		assert.Equal(t, tc.want, c.resolve(tc.in), tc.in)
	}

	// A directory walk lists the link itself; remap resolves it again.
	assert.Equal(t, "/proc/42/root/etc/shadow", c.remap("/proc/42/root/config/escape.yml"))
	assert.Equal(t, "", c.remap("/proc/43/root/config/services.yml"))
	assert.Equal(t, "", c.remap("/proc/42/rootx/config/services.yml"))
	assert.Equal(t, "/etc/x", traefikStart{}.remap("/etc/x"))

	// A link below a process root is not read, should one appear after the
	// walk resolved its path.
	assert.ErrorIs(t, traefikCheckFile(afs, "/proc/42/root/config/escape.yml"), errTraefikNotFile)
	assert.NoError(t, traefikCheckFile(afs, "/proc/42/root/config/services.yml"))

	// The walk lists only what the walker resolves.
	files := traefikDynamicFiles(afs, traefik.Static{FileDirectory: "/config"}, c)
	assert.Equal(t, []string{"/proc/42/root/etc/shadow", "/proc/42/root/etc/passwd", "/proc/42/root/config/services.yml"}, files)
}

func TestTraefikReadFile(t *testing.T) {
	// Synthetic: a file over the size bound, and a directory.
	base := t.TempDir()
	big := filepath.Join(base, "big.json")
	f, err := os.Create(big)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(traefikMaxFileSize+1))
	require.NoError(t, f.Close())
	require.NoError(t, os.WriteFile(filepath.Join(base, "ok.yml"), []byte("x: 1\n"), 0o644))
	afs := &afero.Afero{Fs: afero.NewBasePathFs(afero.NewOsFs(), base)}

	_, err = traefikReadFile(afs, "/big.json")
	assert.ErrorIs(t, err, errTraefikTooLarge)
	_, err = traefikReadFile(afs, "/")
	assert.ErrorIs(t, err, errTraefikNotFile)
	_, err = traefikReadFile(afs, "")
	assert.ErrorIs(t, err, fs.ErrNotExist)
	data, err := traefikReadFile(afs, "/ok.yml")
	require.NoError(t, err)
	assert.Equal(t, "x: 1\n", string(data))
}
