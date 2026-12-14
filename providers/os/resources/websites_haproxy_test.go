// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/haproxy"
	"go.mondoo.com/mql/utils/syncx"
)

// mockRuntime is a runtime over files and command outputs held in memory.
// Every parent directory of a file is listed as a directory.
func mockRuntime(t *testing.T, platform *inventory.Platform, files map[string]string, commands map[string]string) (*plugin.Runtime, *commandCountingConn) {
	t.Helper()
	data := &mock.TomlData{Files: map[string]*mock.MockFileData{}, Commands: map[string]*mock.Command{}}
	for p, content := range files {
		data.Files[p] = &mock.MockFileData{Path: p, Content: content, StatData: mock.FileInfo{Mode: 0o644, Size: int64(len(content))}}
		for dir := p[:strings.LastIndex(p, "/")]; dir != ""; dir = dir[:strings.LastIndex(dir, "/")] {
			if _, ok := data.Files[dir]; !ok {
				data.Files[dir] = &mock.MockFileData{Path: dir, StatData: mock.FileInfo{Mode: 0o755 | fs.ModeDir, IsDir: true}}
			}
		}
	}
	for cmd, stdout := range commands {
		data.Commands[cmd] = &mock.Command{Command: cmd, Stdout: stdout}
	}
	m, err := mock.New(0, &inventory.Asset{Platform: platform}, mock.WithData(data))
	require.NoError(t, err)
	conn := &commandCountingConn{Connection: m}
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}, conn
}

// haproxyMeasuredConfig is the configuration of the measured HAProxy host,
// at /opt/lb/haproxy.cfg.
const haproxyMeasuredConfig = `global
	log /dev/log local0
	stats socket /run/haproxy/admin.sock mode 660 level admin
	user haproxy
	group haproxy
	daemon
	crt-base /opt/lb/certs
	limited-quic

defaults
	log global
	mode http
	option httplog
	timeout connect 5s
	timeout client 50s
	timeout server 50s

frontend fe_http
	bind :80
	bind :::80 v6only
	http-request redirect scheme https code 301

frontend fe_https
	bind :443 ssl crt default.pem crt sites/ alpn h2,http/1.1
	bind quic4@:443 ssl crt default.pem crt sites/ alpn h3
	acl host_shop hdr(host) -i shop.example.com www.shop.example.com
	acl host_api req.hdr(host),lower -m str api.example.com:443
	acl path_admin path_beg /admin
	use_backend be_admin if host_shop path_admin
	use_backend be_shop if host_shop
	use_backend be_api if host_api || { ssl_fc_sni -i api2.example.com }
	use_backend be_apps if { hdr_end(host) -i .apps.example.com }
	use_backend be_blocked unless { src 10.0.0.0/8 }
	default_backend be_default

frontend fe_mapped
	bind 127.0.0.1:8443 ssl crt-list /opt/lb/crt-list.txt
	use_backend %[req.hdr(host),lower,map(/opt/lb/maps/hosts.map,be_default)]

frontend fe_db
	mode tcp
	bind :5432
	default_backend be_db

backend be_shop
	server s1 127.0.0.1:9001
backend be_admin
	server s1 127.0.0.1:9002
backend be_api
	server s1 127.0.0.1:9003
backend be_apps
	server s1 127.0.0.1:9004
backend be_blocked
	http-request deny
backend be_default
	server s1 127.0.0.1:9005
backend be_db
	mode tcp
	server s1 127.0.0.1:15432
`

// haproxyMeasuredFiles is the measured HAProxy host: haproxy built into
// /opt/haproxy-custom, its configuration in /opt/lb loaded with two -f
// arguments, its pid file in /opt/lb. Nothing is where websites looks for an
// installed haproxy, so only the running process finds it.
var haproxyMeasuredFiles = map[string]string{
	"/opt/lb/haproxy.cfg": haproxyMeasuredConfig,
	"/opt/lb/conf.d/10-stats.cfg": `listen stats
	bind 127.0.0.1:8404
	bind [::1]:8404
	stats enable
	stats uri /stats
	server local 127.0.0.1:9006

frontend fe_disabled
	disabled
	bind :8081
	default_backend be_default
`,
	"/opt/lb/maps/hosts.map": "# host to backend\nblog.example.com be_shop\ndocs.example.com\tbe_api\n",
	"/opt/lb/lb.pid":         "19\n",
	"/proc/19/cmdline":       "/opt/haproxy-custom/sbin/haproxy\x00-D\x00-f\x00/opt/lb/haproxy.cfg\x00-f\x00/opt/lb/conf.d\x00-p\x00/opt/lb/lb.pid\x00",
	"/proc/19/stat":          "19 (haproxy) S 1 19",
}

var haproxyMeasuredCommands = map[string]string{
	"pgrep -lx 'nginx|httpd|apache2|haproxy|traefik'": "19 haproxy\n",
	"pgrep -x 'haproxy'":                              "19\n",
}

// Measured: debian:13 haproxy 3.0.11-1+deb13u5, 2026-12-03, the binary moved
// to /opt/haproxy-custom/sbin and started with
// `-D -f /opt/lb/haproxy.cfg -f /opt/lb/conf.d -p /opt/lb/lb.pid`; the
// expected rows are what the live scan of that host returned. Each routed host
// name is a site with the backend its requests for `/` reach: shop's
// host-and-path rule to be_admin does not decide `/`, the map file routes its
// keys, and the `unless` rule names no site. The redirect-only frontend on
// port 80 is one site on both address families, the tcp frontend and the
// disabled one are none, and the listen section is its own backend. Fails if
// a running haproxy outside the well-known paths is not read, if the -f
// directory is not loaded, or if any of the routing rules above is read
// differently.
func TestWebsitesHaproxyOutsideDefaultPaths(t *testing.T) {
	runtime, _ := mockRuntime(t, debianPlatform, haproxyMeasuredFiles, haproxyMeasuredCommands)
	main, stats := "/opt/lb/haproxy.cfg", "/opt/lb/conf.d/10-stats.cfg"
	haproxy := []any{"haproxy"}
	assert.Equal(t, []siteRow{
		{name: "", address: "*", port: 80, sources: haproxy, file: main, isDefault: true},
		{name: "shop.example.com", address: "*", port: 443, tls: true, sources: haproxy, file: main, proxyTarget: "be_shop"},
		{name: "www.shop.example.com", address: "*", port: 443, tls: true, sources: haproxy, file: main, proxyTarget: "be_shop"},
		{name: "api.example.com", address: "*", port: 443, tls: true, sources: haproxy, file: main, proxyTarget: "be_api"},
		{name: "api2.example.com", address: "*", port: 443, tls: true, sources: haproxy, file: main, proxyTarget: "be_api"},
		{name: "*.apps.example.com", address: "*", port: 443, tls: true, sources: haproxy, file: main, proxyTarget: "be_apps"},
		{name: "", address: "*", port: 443, tls: true, sources: haproxy, file: main, proxyTarget: "be_default", isDefault: true},
		{name: "blog.example.com", address: "127.0.0.1", port: 8443, tls: true, sources: haproxy, file: main, proxyTarget: "be_shop"},
		{name: "docs.example.com", address: "127.0.0.1", port: 8443, tls: true, sources: haproxy, file: main, proxyTarget: "be_api"},
		{name: "", address: "127.0.0.1", port: 8443, tls: true, sources: haproxy, file: main, proxyTarget: "be_default", isDefault: true},
		{name: "", address: "127.0.0.1", port: 8404, sources: haproxy, file: stats, proxyTarget: "stats", isDefault: true},
		{name: "", address: "::1", port: 8404, sources: haproxy, file: stats, proxyTarget: "stats", isDefault: true},
	}, listWebsites(t, runtime))
}

// Measured: debian:13 haproxy 3.0.11-1+deb13u5, 2026-12-03. The package's
// haproxy.cfg has a global and a defaults section in mode http and no
// frontend, so a fresh install serves no site. Fails if a defaults section
// or the installed check alone yields a site.
func TestWebsitesHaproxyStockDebian(t *testing.T) {
	runtime, _ := mockRuntime(t, debianPlatform, map[string]string{
		"/usr/sbin/haproxy":        "",
		"/etc/haproxy/haproxy.cfg": "global\n\tlog /dev/log\tlocal0\n\tdaemon\n\tcrt-base /etc/ssl/private\n\ndefaults\n\tlog\tglobal\n\tmode\thttp\n\toption\thttplog\n",
	}, nil)
	assert.Empty(t, listWebsites(t, runtime))
}

// Measured: debian:13 haproxy 3.0.11, `haproxy -c`, 2026-12-03. A proxy
// without `from` inherits from the last defaults section before it, named or
// not (a later `defaults named_tcp` made a frontend tcp), and a defaults
// section's `from` passes on mode and default_backend. Synthetic: the `from`
// on the proxy itself and a section without any defaults.
func TestHaproxyDefaultsSetting(t *testing.T) {
	cfg, err := haproxy.Parse("haproxy.cfg", strings.NewReader(`
defaults
	mode http
defaults named_tcp
	mode tcp
defaults base
	mode http
	default_backend be_base
defaults child from base
	timeout client 5s
`))
	require.NoError(t, err)
	defaults := cfg.Sections

	assert.Equal(t, "", haproxyDefaultsSetting(nil, "", "mode"))
	assert.Equal(t, "tcp", haproxyDefaultsSetting(defaults[:2], "", "mode"))
	assert.Equal(t, "http", haproxyDefaultsSetting(defaults, "", "mode"))
	assert.Equal(t, "be_base", haproxyDefaultsSetting(defaults, "", "default_backend"))
	assert.Equal(t, "tcp", haproxyDefaultsSetting(defaults, "named_tcp", "mode"))
	assert.Equal(t, "", haproxyDefaultsSetting(defaults, "named_tcp", "default_backend"))
	assert.Equal(t, "", haproxyDefaultsSetting(defaults, "missing", "mode"))
}

// Synthetic: no target showed these. Proxies without their own mode follow
// their defaults; with no defaults at all haproxy runs tcp, which serves no
// website. A listen section without servers and without default_backend has
// no default target, and neither does a frontend that routes names without a
// default backend.
func TestHaproxySiteProxies(t *testing.T) {
	cfg, err := haproxy.Parse("/etc/haproxy/haproxy.cfg", strings.NewReader(`
frontend before_defaults
	bind :8000
defaults
	mode http
frontend named_only
	bind :8001
	use_backend be_a if { hdr(host) -i a.example.com }
listen stats_page
	bind :8002
	stats enable
defaults tcp_defaults
	mode tcp
frontend tcp_inherited
	bind :8003
frontend http_override
	mode http
	bind :8004
`))
	require.NoError(t, err)

	proxies := haproxySiteProxies(cfg, "", nil)
	var ports []int64
	for _, p := range proxies {
		ports = append(ports, p.endpoints[0].port)
	}
	assert.Equal(t, []int64{8001, 8002, 8004}, ports)

	entries := haproxyWebsiteEntries(proxies)
	type row struct {
		name      string
		port      int64
		isDefault bool
	}
	var rows []row
	for _, e := range entries {
		rows = append(rows, row{e.name, e.port, e.isDefault})
	}
	assert.Equal(t, []row{
		{"a.example.com", 8001, false},
		{"", 8002, true},
		{"", 8004, true},
	}, rows)
}

// Synthetic: bind address forms the configuration manual lists; the measured
// host showed `:80`, `:::80`, `:443`, `quic4@:443`, `127.0.0.1:8443` and
// `[::1]:8404`.
func TestParseHaproxyBindAddress(t *testing.T) {
	tests := []struct {
		in      string
		address string
		ports   []int64
		quic    bool
		ok      bool
	}{
		{in: ":80", address: "*", ports: []int64{80}, ok: true},
		{in: "*:80", address: "*", ports: []int64{80}, ok: true},
		{in: "0.0.0.0:80", address: "*", ports: []int64{80}, ok: true},
		{in: ":::80", address: "*", ports: []int64{80}, ok: true},
		{in: "[::]:443", address: "*", ports: []int64{443}, ok: true},
		{in: "[::1]:8404", address: "::1", ports: []int64{8404}, ok: true},
		{in: "2001:db8::1:443", address: "2001:db8::1", ports: []int64{443}, ok: true},
		{in: "127.0.0.1:8443", address: "127.0.0.1", ports: []int64{8443}, ok: true},
		{in: "LB.example.com:80", address: "lb.example.com", ports: []int64{80}, ok: true},
		{in: "ipv4@:80", address: "*", ports: []int64{80}, ok: true},
		{in: "ipv6@[::1]:80", address: "::1", ports: []int64{80}, ok: true},
		{in: "quic4@:443", address: "*", ports: []int64{443}, quic: true, ok: true},
		{in: "*:8080-8082", address: "*", ports: []int64{8080, 8081, 8082}, ok: true},
		{in: "unix@/run/haproxy.sock"},
		{in: "/run/haproxy.sock"},
		{in: "abns@frontend"},
		{in: "fd@3"},
		{in: "udp@:514"},
		{in: "127.0.0.1"},
		{in: ":${PORT}"},
		{in: ":0"},
		{in: ":70000"},
		{in: ":90-80"},
	}
	for _, tc := range tests {
		address, ports, quic, ok := parseHaproxyBindAddress(tc.in)
		assert.Equal(t, tc.ok, ok, tc.in)
		assert.Equal(t, tc.address, address, tc.in)
		assert.Equal(t, tc.ports, ports, tc.in)
		assert.Equal(t, tc.quic, quic, tc.in)
	}
}

// Synthetic: no target showed these. A bind's TLS comes from its ssl
// parameter, or from QUIC; certificates go only with TLS listeners.
func TestHaproxyBindEndpoints(t *testing.T) {
	eps := haproxyBindEndpoints([]string{":80,quic4@:443,unix@/run/x.sock", "crt", "site.pem"}, "/etc/ssl/private", "/")
	require.Len(t, eps, 2)
	assert.Equal(t, int64(80), eps[0].port)
	assert.False(t, eps[0].tls)
	assert.Nil(t, eps[0].certs)
	assert.Equal(t, int64(443), eps[1].port)
	assert.True(t, eps[1].tls)
	require.NotNil(t, eps[1].certs)
	assert.Equal(t, []haproxyCertSpec{{path: "/etc/ssl/private/site.pem"}}, eps[1].certs.specs)
}

// haproxyRoutesOf parses one frontend section and reads its routes.
func haproxyRoutesOf(t *testing.T, section string, fallback string, files map[string]string) ([]haproxySiteRoute, string) {
	t.Helper()
	cfg, err := haproxy.Parse("haproxy.cfg", strings.NewReader("frontend fe\n"+section))
	require.NoError(t, err)
	readFile := func(p string) ([]byte, error) {
		if c, ok := files[p]; ok {
			return []byte(c), nil
		}
		return nil, fs.ErrNotExist
	}
	return haproxyRoutes(cfg.Sections[0].Directives, fallback, readFile)
}

// Synthetic: no target showed these. The forms a host rule can take: named
// ACLs defined twice (their patterns add up), anonymous ACLs, `||` between
// alternatives, the match methods in the criterion's name and in -m, a port
// on the Host header, patterns from a -f file, and ACLs that test something
// other than the host name. A name a host-and-path rule names takes its
// backend from a later rule on the host alone, or the default.
func TestHaproxyRoutes(t *testing.T) {
	routes, target := haproxyRoutesOf(t, `
	acl app hdr(host) -i App.example.com
	acl app hdr(Host) -i app.example.com:8443 www.app.example.com
	acl api path_beg /api
	acl internal src 10.0.0.0/8
	acl hosts_file hdr(host) -f /etc/haproxy/hosts.lst
	acl any_host hdr(host) -m found
	use_backend be_app_api if app api
	use_backend be_app if app
	use_backend be_dom if { hdr_dom(host) -i example.org }
	use_backend be_beg if { hdr_beg(host) www. }
	use_backend be_reg if { hdr_reg(host) ^(foo|bar)[.]example[.]net$ }
	use_backend be_sni if { ssl_fc_sni -m end .example.io }
	use_backend be_file if hosts_file
	use_backend be_only_api if host_api_missing api
	use_backend be_any if any_host
	use_backend be_internal if internal
	use_backend be_neg if !app
	use_backend be_mixed if { hdr(host) -i mixed.example.com } || api
	use_backend be_api_only if api || { req.hdr(host),lower -i alt.example.com }
	default_backend be_default
`, "", map[string]string{"/etc/haproxy/hosts.lst": "# hosts\nfile.example.com\n\nfile2.example.com\n"})

	assert.Equal(t, "", target, "default_backend is read by the caller, not here")
	assert.Equal(t, []haproxySiteRoute{
		{name: "app.example.com", target: "be_app"},
		{name: "www.app.example.com", target: "be_app"},
		{name: "example.org", target: "be_dom"},
		{name: "*.example.org", target: "be_dom"},
		{name: "www.*", target: "be_beg"},
		{name: "~^(foo|bar)[.]example[.]net$", target: "be_reg"},
		{name: "*.example.io", target: "be_sni"},
		{name: "file.example.com", target: "be_file"},
		{name: "file2.example.com", target: "be_file"},
		{name: "mixed.example.com", target: "be_mixed"},
		{name: "alt.example.com", target: "be_api_only"},
	}, routes)
}

// Synthetic: no target showed these. A name only a host-and-path rule names
// gets the default backend for `/`. An unconditional use_backend takes every
// request that reaches it: it is the default, and the rules after it never
// apply. A map lookup without a default leaves the unmatched names to the
// default backend.
func TestHaproxyRoutesDefaults(t *testing.T) {
	routes, target := haproxyRoutesOf(t, `
	use_backend be_admin if { hdr(host) -i admin.example.com } { path_beg /admin }
	use_backend be_all
	use_backend be_never if { hdr(host) -i never.example.com }
`, "be_default", nil)
	assert.Equal(t, "be_all", target)
	assert.Equal(t, []haproxySiteRoute{{name: "admin.example.com", target: "be_all"}}, routes)

	routes, target = haproxyRoutesOf(t, `
	use_backend %[req.hdr(host),lower,map_dom(/etc/haproxy/domains.map)]
	use_backend be_late if { hdr(host) -i late.example.com }
`, "be_default", map[string]string{"/etc/haproxy/domains.map": "example.com be_example\n"})
	assert.Equal(t, "be_default", target)
	assert.Equal(t, []haproxySiteRoute{
		{name: "example.com", target: "be_example"},
		{name: "*.example.com", target: "be_example"},
		{name: "late.example.com", target: "be_late"},
	}, routes)
}

// Synthetic: dynamic backend names that are not a map lookup on the host
// route no name: a header other than Host, a lookup of the backend named
// after the host itself, and a map file that cannot be read.
func TestHaproxyMapRoutes(t *testing.T) {
	read := func(string) ([]byte, error) { return nil, errors.New("denied") }
	_, ok := haproxyMapRoutes("be_static", read)
	assert.False(t, ok)
	_, ok = haproxyMapRoutes("%[req.hdr(x-tenant),map(/etc/haproxy/t.map)]", read)
	assert.False(t, ok)
	_, ok = haproxyMapRoutes("%[req.hdr(host),lower]", read)
	assert.False(t, ok)

	mapped, ok := haproxyMapRoutes("%[req.hdr(host),lower,map(/etc/haproxy/hosts.map,be_fallback)]", read)
	assert.True(t, ok)
	assert.Equal(t, haproxyMapped{fallback: "be_fallback"}, mapped)
}

// Synthetic: sample fetches no target showed. Converters that keep the value
// a host name keep it a host match; any other converter makes the patterns
// unreadable.
func TestHaproxyHostFetch(t *testing.T) {
	for expr, method := range map[string]string{
		"hdr(host)":                     "str",
		"hdr(Host,-1)":                  "str",
		"req.hdr(host),lower":           "str",
		"req.fhdr(host),host_only":      "str",
		"req.hdr(host),field(1,:)":      "str",
		"hdr_end(host)":                 "end",
		"hdr_dom(host)":                 "dom",
		"ssl_fc_sni":                    "str",
		"ssl_fc_sni_end":                "end",
		"req.ssl_sni,lower":             "str",
		"req_ssl_sni":                   "str",
		"req.hdr(host),word(1, :)":      "str",
		"hdr_reg(host)":                 "reg",
		"hdr_beg(host),lower,host_only": "beg",
	} {
		got, ok := haproxyHostFetch(expr)
		assert.True(t, ok, expr)
		assert.Equal(t, method, got, expr)
	}
	for _, expr := range []string{"hdr(x-forwarded-host)", "path_beg", "base_dom", "src", "req.hdr(host),regsub(a,b)", "req.hdr(host),map(/x)"} {
		_, ok := haproxyHostFetch(expr)
		assert.False(t, ok, expr)
	}
}

// Synthetic: the certificate arguments of a bind line in the forms the
// configuration manual lists; the measured host used `crt default.pem crt
// sites/` under crt-base and a crt-list with an absolute path.
func TestHaproxyBindCertSpecs(t *testing.T) {
	assert.Equal(t, []haproxyCertSpec{
		{path: "/opt/lb/certs/default.pem"},
		{path: "/opt/lb/certs/sites"},
		{path: "/etc/haproxy/crt-list.txt", list: true},
		{path: "/opt/lb/certs/fallback.pem", isDefault: true},
	}, haproxyBindCertSpecs([]string{"ssl", "crt", "default.pem", "crt", "sites/", "alpn", "h2", "crt-list", "/etc/haproxy/crt-list.txt", "default-crt", "fallback.pem", "crt", "@store/site"}, "/opt/lb/certs", "/"))
	assert.Equal(t, []haproxyCertSpec{{path: "site.pem"}}, haproxyBindCertSpecs([]string{"crt", "site.pem"}, "", ""))
	assert.Empty(t, haproxyBindCertSpecs([]string{"ssl", "crt"}, "", ""))
}

// Measured: the crt-list of the measured host, haproxy 3.0.11, 2026-12-03.
// Synthetic: the `!` exclusion and an option block spanning several words.
func TestParseHaproxyCrtList(t *testing.T) {
	assert.Equal(t, []haproxyCrtListEntry{
		{path: "/opt/lb/certs/default.pem"},
		{path: "/opt/lb/certs/sites/shop.pem", names: []string{"shop.example.com", "www.shop.example.com"}},
		{path: "/opt/lb/certs/sites/wild-apps.pem"},
		{path: "/opt/lb/certs/wild.pem", names: []string{"*.example.org"}, excluded: []string{"secret.example.org"}},
	}, parseHaproxyCrtList([]byte(`# certificate, options, SNI filters
/opt/lb/certs/default.pem
sites/shop.pem [alpn h2] shop.example.com www.shop.example.com
sites/wild-apps.pem

wild.pem [alpn h2 ssl-min-ver TLSv1.2] *.Example.org !secret.example.org
`), "/opt/lb/certs", "/"))
}

// Synthetic: haproxy's documented rule for the files of a crt directory.
func TestHaproxyCertDirFile(t *testing.T) {
	assert.True(t, haproxyCertDirFile("site.pem"))
	assert.True(t, haproxyCertDirFile("site.crt"))
	for _, name := range []string{"site.pem.key", "site.pem.issuer", "site.pem.ocsp", "site.pem.sctl"} {
		assert.False(t, haproxyCertDirFile(name), name)
	}
}
