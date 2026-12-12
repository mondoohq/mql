// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/systemd"
)

// TestHaproxyVersionRegex_RuntimeOutput covers the regex used against
// `haproxy -v` output. Both the legacy "HA-Proxy" and modern "HAProxy"
// banners must yield the same captured version body.
func TestHaproxyVersionRegex_RuntimeOutput(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "modern 2.x banner",
			in:   "HAProxy version 2.8.24-eea79933d 2026/05/11 - https://haproxy.org/\nStatus: long-term supported branch",
			want: "2.8.24-eea79933d",
		},
		{
			name: "legacy 1.x banner",
			in:   "HA-Proxy version 1.8.31-1ppa1~jammy 2020/01/08 - https://haproxy.org/",
			want: "1.8.31-1ppa1~jammy",
		},
		{
			name: "no banner present",
			in:   "some unrelated text",
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := reHaproxyVersion.FindStringSubmatch(tc.in)
			if tc.want == "" {
				assert.Nil(t, m)
				return
			}
			require.Len(t, m, 2)
			assert.Equal(t, tc.want, m[1])
		})
	}
}

// TestHaproxyEmbeddedVersionRegex guards against the regression where the
// previous binary-scan logic returned "2.5." from the deprecation message
// `parsing [...]: the '...' keyword is not supported any more since
// HAProxy version 2.5.`. The replacement anchors on the `, released
// YYYY/MM/DD` marker so only the real embedded version string matches.
func TestHaproxyEmbeddedVersionRegex(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "real embedded version literal",
			in:   "0\x00 version 2.8.24-eea79933d, released 2026/05/11\nGCC: (Debian 14.2.0-19) 14.2.0\n",
			want: "2.8.24-eea79933d",
		},
		{
			name: "deprecation message must NOT match",
			in:   "parsing [%s:%d]: the '%s' keyword is not supported any more since HAProxy version 2.5.\ndispatch",
			want: "",
		},
		{
			name: "printf format string must NOT match",
			in:   "HAProxy version %s %s - https://haproxy.org/\nStatus: long-term",
			want: "",
		},
		{
			name: "version without suffix",
			in:   "padding\x00 version 3.0.0, released 2026/01/15\nGCC:",
			want: "3.0.0",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := reHaproxyEmbeddedVersion.FindStringSubmatch(tc.in)
			if tc.want == "" {
				assert.Nil(t, m, "unexpected match: %v", m)
				return
			}
			require.Len(t, m, 2)
			assert.Equal(t, tc.want, m[1])
		})
	}
}

// TestScanHaproxyBinary_FullScan exercises the chunked-read path against
// an afero in-memory file that holds the embedded version literal beyond
// the first 64 KiB so the carry-over logic gets exercised.
func TestScanHaproxyBinary_FullScan(t *testing.T) {
	fs := afero.NewMemMapFs()

	// Push the version literal past the first chunk boundary so the
	// rolling-overlap path is the one that finds it.
	padding := make([]byte, 80*1024)
	for i := range padding {
		padding[i] = 'x'
	}
	body := append(padding, []byte(" version 2.9.1, released 2026/03/01\nGCC:")...)
	require.NoError(t, afero.WriteFile(fs, "/usr/sbin/haproxy", body, 0o755))

	v := scanHaproxyBinary(&afero.Afero{Fs: fs}, "/usr/sbin/haproxy")
	assert.Equal(t, "2.9.1", v)

	// Non-existent path must return empty, not panic.
	assert.Equal(t, "", scanHaproxyBinary(&afero.Afero{Fs: fs}, "/nope"))

	// A binary that lacks the marker entirely returns empty (no false-
	// positive from a stray `version` token).
	require.NoError(t, afero.WriteFile(fs, "/no-marker", []byte("hello version foo bar"), 0o644))
	assert.Equal(t, "", scanHaproxyBinary(&afero.Afero{Fs: fs}, "/no-marker"))
}

func writeHaproxyFS(t *testing.T, files map[string]string) *afero.Afero {
	t.Helper()
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	for p, c := range files {
		require.NoError(t, afs.WriteFile(p, []byte(c), 0o644))
	}
	return afs
}

// Ubuntu 24.04 [Service] lines that decide the haproxy command line.
const ubuntu2404HaproxyService = `[Service]
EnvironmentFile=-/etc/default/haproxy
EnvironmentFile=-/etc/sysconfig/haproxy
Environment="CONFIG=/etc/haproxy/haproxy.cfg" "PIDFILE=/run/haproxy.pid" "EXTRAOPTS=-S /run/haproxy-master.sock"
ExecStart=/usr/sbin/haproxy -Ws -f $CONFIG -p $PIDFILE $EXTRAOPTS
`

func TestHaproxyServiceLaunch_IgnoresUnpassedConfD(t *testing.T) {
	// conf.d exists but neither the unit nor /etc/default/haproxy passes it.
	afs := writeHaproxyFS(t, map[string]string{
		"/lib/systemd/system/haproxy.service": ubuntu2404HaproxyService,
		"/etc/default/haproxy":                "#CONFIG=\"/etc/haproxy/haproxy.cfg\"\n#EXTRAOPTS=\"-de -m 16\"\n",
		"/etc/haproxy/haproxy.cfg":            "global\n",
		"/etc/haproxy/conf.d/legacy.cfg":      "frontend legacy_unloaded\n\tbind *:9999\n",
	})
	got, env, dir := haproxyServiceLaunch(afs, systemd.AllDropInDirs)
	assert.Equal(t, []string{"/etc/haproxy/haproxy.cfg"}, got.Configs)
	assert.Equal(t, "/run/haproxy.pid", got.PidFile)
	// No WorkingDirectory=: systemd starts a system service in /.
	assert.Equal(t, "/", dir)
	// The unit's Environment= is the environment haproxy reads its
	// configuration with; the commented lines of /etc/default/haproxy add
	// nothing.
	assert.Equal(t, map[string]string{
		"CONFIG":    "/etc/haproxy/haproxy.cfg",
		"PIDFILE":   "/run/haproxy.pid",
		"EXTRAOPTS": "-S /run/haproxy-master.sock",
	}, env)
}

func TestHaproxyServiceLaunch_DropInAndDefaults(t *testing.T) {
	afs := writeHaproxyFS(t, map[string]string{
		"/lib/systemd/system/haproxy.service":                 ubuntu2404HaproxyService,
		"/etc/default/haproxy":                                "EXTRAOPTS=\"-f /etc/haproxy/conf.d\"\n",
		"/etc/systemd/system/haproxy.service.d/override.conf": "[Service]\nEnvironment=CONFIG=/srv/lb.cfg\nWorkingDirectory=-/srv/lb/\n",
	})
	got, env, dir := haproxyServiceLaunch(afs, systemd.AllDropInDirs)
	assert.Equal(t, []string{"/srv/lb.cfg", "/etc/haproxy/conf.d"}, got.Configs)
	assert.Equal(t, "/srv/lb.cfg", env["CONFIG"])
	assert.Equal(t, "-f /etc/haproxy/conf.d", env["EXTRAOPTS"])
	// Synthetic: the drop-in's WorkingDirectory=, its `-` prefix removed.
	assert.Equal(t, "/srv/lb", dir)

	got, env, dir = haproxyServiceLaunch(writeHaproxyFS(t, nil), systemd.AllDropInDirs)
	assert.Empty(t, got.Configs)
	assert.Nil(t, env)
	assert.Empty(t, dir)

	// Synthetic: `~` is the home of User=, which is not resolved.
	afs = writeHaproxyFS(t, map[string]string{
		"/lib/systemd/system/haproxy.service":                 ubuntu2404HaproxyService,
		"/etc/systemd/system/haproxy.service.d/override.conf": "[Service]\nWorkingDirectory=~\n",
	})
	_, _, dir = haproxyServiceLaunch(afs, systemd.AllDropInDirs)
	assert.Empty(t, dir)
}

func TestHaproxyProcessConfigs(t *testing.T) {
	afs := writeHaproxyFS(t, map[string]string{
		"/run/haproxy.pid":    "22176\n",
		"/proc/22176/cmdline": "/usr/sbin/haproxy\x00-Ws\x00-f\x00/etc/haproxy/haproxy.cfg\x00-f\x00/etc/haproxy/conf.d\x00-p\x00/run/haproxy.pid\x00",
		"/run/stale.pid":      "4242\n",
		"/proc/4242/cmdline":  "/usr/sbin/sshd\x00-f\x00/etc/ssh/sshd_config\x00",
		"/run/garbage.pid":    "not-a-pid\n",
		"/proc/22176/environ": "LANG=C\x00TLS_MIN=TLSv1.2\x00HAPROXY_MWORKER=1\x00",
		"/run/noenv.pid":      "5150\n",
		"/proc/5150/cmdline":  "haproxy\x00-f\x00/srv/lb.cfg\x00",
	})
	afs = &afero.Afero{Fs: &linkFs{Fs: afs.Fs, links: map[string]string{"/proc/22176/cwd": "/"}}}
	configs, env, dir := haproxyProcessConfigs(afs, "/run/haproxy.pid")
	assert.Equal(t, []string{"/etc/haproxy/haproxy.cfg", "/etc/haproxy/conf.d"}, configs)
	assert.Equal(t, map[string]string{"LANG": "C", "TLS_MIN": "TLSv1.2", "HAPROXY_MWORKER": "1"}, env)
	assert.Equal(t, "/", dir)

	// An environment or directory that can't be read is not known, rather
	// than empty or /.
	configs, env, dir = haproxyProcessConfigs(afs, "/run/noenv.pid")
	assert.Equal(t, []string{"/srv/lb.cfg"}, configs)
	assert.Nil(t, env)
	assert.Empty(t, dir)

	for _, pidFile := range []string{"/run/stale.pid", "/run/garbage.pid", "/run/missing.pid"} {
		configs, env, dir = haproxyProcessConfigs(afs, pidFile)
		assert.Nil(t, configs, pidFile)
		assert.Nil(t, env, pidFile)
		assert.Empty(t, dir, pidFile)
	}
}

func TestHaproxyParseEnv(t *testing.T) {
	// Synthetic: the variables haproxy exports once it runs were not set
	// while it read the configuration.
	assert.Nil(t, haproxyParseEnv(nil))
	assert.Equal(t, map[string]string{"TLS_MIN": "TLSv1.2"}, haproxyParseEnv(map[string]string{
		"TLS_MIN":           "TLSv1.2",
		"HAPROXY_MWORKER":   "1",
		"HAPROXY_LOCALPEER": "lb1",
		"HAPROXY_CFGFILES":  "/etc/haproxy/haproxy.cfg",
	}))
}

func TestExpandHaproxyConfigArg(t *testing.T) {
	afs := writeHaproxyFS(t, map[string]string{
		"/etc/haproxy/haproxy.cfg":     "",
		"/etc/haproxy/conf.d/20-b.cfg": "",
		"/etc/haproxy/conf.d/10-a.cfg": "",
		"/etc/haproxy/conf.d/README":   "",
	})
	assert.Equal(t, []string{"/etc/haproxy/conf.d/10-a.cfg", "/etc/haproxy/conf.d/20-b.cfg"}, expandHaproxyConfigArg(afs, "/etc/haproxy/conf.d"))
	assert.Equal(t, []string{"/etc/haproxy/haproxy.cfg"}, expandHaproxyConfigArg(afs, "/etc/haproxy/haproxy.cfg"))
}

// /etc/systemd/system/service.d applies to haproxy.service too, on systemd
// releases that read type-level drop-ins.
func TestHaproxyServiceLaunch_TypeLevelDropIn(t *testing.T) {
	afs := writeHaproxyFS(t, map[string]string{
		"/lib/systemd/system/haproxy.service":   ubuntu2404HaproxyService,
		"/etc/systemd/system/service.d/zz.conf": "[Service]\nEnvironment=CONFIG=/srv/lb.cfg\n",
	})
	got, _, _ := haproxyServiceLaunch(afs, systemd.AllDropInDirs)
	assert.Equal(t, []string{"/srv/lb.cfg"}, got.Configs)
	got, _, _ = haproxyServiceLaunch(afs, systemd.DropInDirsForVersion(241, false))
	assert.Equal(t, []string{"/etc/haproxy/haproxy.cfg"}, got.Configs)
}

func TestDropInDirsOnDisk(t *testing.T) {
	// RHEL 7: systemd 219, no libsystemd-shared
	rhel7 := writeHaproxyFS(t, map[string]string{"/usr/lib/systemd/systemd": ""})
	assert.Equal(t, systemd.DropInDirs{}, dropInDirsOnDisk(rhel7, true))

	// RHEL 8: 239 with the type-level backport
	rhel8 := writeHaproxyFS(t, map[string]string{
		"/usr/lib/systemd/systemd":                  "",
		"/usr/lib/systemd/libsystemd-shared-239.so": "",
	})
	assert.Equal(t, systemd.DropInDirs{Prefix: true, TypeLevel: true}, dropInDirsOnDisk(rhel8, true))

	// Debian 10: 241, no backport
	deb10 := writeHaproxyFS(t, map[string]string{
		"/lib/systemd/systemd":                  "",
		"/lib/systemd/libsystemd-shared-241.so": "",
	})
	assert.Equal(t, systemd.DropInDirs{Prefix: true}, dropInDirsOnDisk(deb10, false))

	// no systemd on disk reads like a current release
	assert.Equal(t, systemd.AllDropInDirs, dropInDirsOnDisk(writeHaproxyFS(t, nil), false))
}

// Homebrew's haproxy service runs `haproxy -f <prefix>/etc/haproxy.cfg`.
// Synthetic: the formula ships no configuration; the file is the one its
// service names. Fails if haproxyConfPath does not look in the Homebrew
// prefix on a Mac.
func TestHaproxyConfPathHomebrew(t *testing.T) {
	rt, _ := mockRuntime(t, macosPlatform, map[string]string{"/usr/local/etc/haproxy.cfg": "global\n"}, nil)
	assert.Equal(t, "/usr/local/etc/haproxy.cfg", haproxyConfPath(rt.Connection.(shared.Connection)))
}

// Measured: haproxy 3.0.11 on Debian 13, 2026-12-09. The bind line and file
// layout below loaded rsa.example.test, ec.example.test and
// list.example.test, each confirmed with `openssl s_client -servername`.
func TestHaproxyBindCertFiles(t *testing.T) {
	fs := afero.NewMemMapFs()
	for _, f := range []string{
		"/etc/haproxy/certs/rsa.pem",
		"/etc/haproxy/certs/dir/ec.pem",
		"/etc/haproxy/certs/dir/ec.pem.key",
		"/etc/haproxy/certs/listed.pem",
	} {
		require.NoError(t, afero.WriteFile(fs, f, []byte("x"), 0o644))
	}
	require.NoError(t, afero.WriteFile(fs, "/etc/haproxy/list.txt", []byte("listed.pem [alpn h2] list.example.test\n"), 0o644))
	afs := &afero.Afero{Fs: fs}

	files, err := haproxyBindCertFiles(afs, strings.Fields(":8443 ssl crt rsa.pem crt dir crt-list /etc/haproxy/list.txt ca-file ca.pem verify optional"), "/etc/haproxy/certs", "/")
	require.NoError(t, err)
	assert.Equal(t, []string{
		"/etc/haproxy/certs/rsa.pem",
		"/etc/haproxy/certs/dir/ec.pem",
		"/etc/haproxy/certs/listed.pem",
	}, files, "the .key companion in the crt directory is not a certificate")

	// Synthetic: a crt-list that does not exist adds nothing; no target showed this.
	files, err = haproxyBindCertFiles(afs, strings.Fields(":443 ssl crt-list /etc/haproxy/missing.txt"), "", "/")
	require.NoError(t, err)
	assert.Empty(t, files)

	// Synthetic: a crt-store reference names no file; no target showed this.
	files, err = haproxyBindCertFiles(afs, strings.Fields(":443 ssl crt @web/site"), "/etc/haproxy/certs", "/")
	require.NoError(t, err)
	assert.Empty(t, files)
}

// Synthetic: the scan reads the configuration the way the installed haproxy
// does. The unit's environment decides the .if branches and fills "${...}",
// the version decides version_atleast(), and the conf.d directory the unit
// passes with -f is read after the main file.
func TestHaproxyConfigConditionsAndEnvironment(t *testing.T) {
	rt, _ := mockRuntime(t, debianPlatform, map[string]string{
		"/lib/systemd/system/haproxy.service": `[Service]
Environment="CONFIG=/etc/haproxy/haproxy.cfg" "TLS_MIN=TLSv1.2" "PUBLIC_PORT=8443"
ExecStart=/usr/sbin/haproxy -Ws -f $CONFIG -f /etc/haproxy/conf.d -p /run/haproxy.pid
`,
		"/etc/haproxy/haproxy.cfg": `global
.if version_atleast(2.5)
    nbthread 4
.else
    nbproc 4
.endif
frontend www
    bind ":${PUBLIC_PORT}" ssl crt /etc/haproxy/site.pem ssl-min-ver "${TLS_MIN}"
.if defined(LEGACY_CLIENTS)
    bind :8444 ssl crt /etc/haproxy/site.pem ssl-min-ver TLSv1.0
.endif
`,
		"/etc/haproxy/conf.d/10-app.cfg": "backend app\n    server s1 10.0.0.1:80 check\n",
	}, map[string]string{
		"haproxy -v 2>&1": "HAProxy version 2.8.5-1ubuntu3 2024/04/01 - https://haproxy.org/\n",
	})

	o, err := NewResource(rt, "haproxy.config", map[string]*llx.RawData{})
	require.NoError(t, err)
	conf := o.(*mqlHaproxyConfig)
	require.Equal(t, "/etc/haproxy/haproxy.cfg", conf.GetFile().Data.Path.Data)

	global := conf.GetGlobal()
	require.NoError(t, global.Error)
	assert.Equal(t, int64(4), global.Data.GetNbthread().Data)
	assert.Equal(t, int64(0), global.Data.GetNbproc().Data)

	frontends := conf.GetFrontends()
	require.NoError(t, frontends.Error)
	require.Len(t, frontends.Data, 1)
	binds := frontends.Data[0].(*mqlHaproxyConfigFrontend).GetBinds()
	require.NoError(t, binds.Error)
	require.Len(t, binds.Data, 1, "LEGACY_CLIENTS is not set, so the TLSv1.0 listener is not loaded")
	bind := binds.Data[0].(*mqlHaproxyConfigBind)
	assert.Equal(t, int64(8443), bind.GetPort().Data)
	assert.Equal(t, "TLSv1.2", bind.GetSslMinVer().Data)

	backends := conf.GetBackends()
	require.NoError(t, backends.Error)
	require.Len(t, backends.Data, 1)
	assert.Equal(t, "app", backends.Data[0].(*mqlHaproxyConfigBackend).GetName().Data)

	errs := conf.GetErrors()
	require.NoError(t, errs.Error)
	assert.Empty(t, errs.Data)
}

// Synthetic: with neither a running haproxy, a unit nor a binary, the
// environment and version are not known. The undecided conditions are
// reported in errors, quoting the line as written.
func TestHaproxyConfigErrorsReportUndecidedConditions(t *testing.T) {
	rt, _ := mockRuntime(t, debianPlatform, map[string]string{
		"/etc/haproxy/haproxy.cfg": `global
.if defined(LEGACY_CLIENTS)
    ssl-default-bind-options ssl-min-ver TLSv1.0
.endif
.if version_atleast(2.5)
    nbthread 4
.endif
`,
	}, nil)
	o, err := NewResource(rt, "haproxy.config", map[string]*llx.RawData{})
	require.NoError(t, err)
	conf := o.(*mqlHaproxyConfig)

	errs := conf.GetErrors()
	require.NoError(t, errs.Error)
	require.Len(t, errs.Data, 2)
	first := errs.Data[0].(*mqlHaproxyConfigError)
	assert.Equal(t, "/etc/haproxy/haproxy.cfg", first.GetFile().Data)
	assert.Equal(t, int64(2), first.GetLine().Data)
	assert.Contains(t, first.GetMessage().Data, "'.if defined(LEGACY_CLIENTS)'")
	assert.Contains(t, errs.Data[1].(*mqlHaproxyConfigError).GetMessage().Data, "version or build")

	global := conf.GetGlobal()
	require.NoError(t, global.Error)
	assert.Empty(t, global.Data.GetSslDefaultBindOptions().Data)
	assert.Equal(t, int64(0), global.Data.GetNbthread().Data)
}

func TestHaproxyLineDir(t *testing.T) {
	// Measured: haproxy 3.2 started in /var/lib/w (see
	// TestParseFiles_DefaultPath in the haproxy package).
	assert.Equal(t, "/cfg", haproxyLineDir("/var/lib/w", "/cfg/conf.d/.."))
	assert.Equal(t, "/var/lib/w", haproxyLineDir("/var/lib/w", ""))
	// Synthetic: an unknown start directory is /, and a relative line
	// directory resolves against the start directory.
	assert.Equal(t, "/", haproxyLineDir("", ""))
	assert.Equal(t, "/srv", haproxyLineDir("/srv/lb", ".."))
}

func TestHaproxyCertPath(t *testing.T) {
	// Measured: haproxy 3.2 with default-path config and `crt-base certs`
	// in /cfg/haproxy.cfg, started in /, loaded crt site.pem from
	// /cfg/certs/site.pem.
	assert.Equal(t, "/cfg/certs/site.pem", haproxyCertPath("site.pem", "certs", "/cfg"))
	// Synthetic: an absolute name or base ignores the directory, and no
	// directory leaves a relative name relative.
	assert.Equal(t, "/etc/ssl/a.pem", haproxyCertPath("/etc/ssl/a.pem", "certs", "/cfg"))
	assert.Equal(t, "/etc/ssl/a.pem", haproxyCertPath("a.pem", "/etc/ssl", "/cfg"))
	assert.Equal(t, "/cfg/a.pem", haproxyCertPath("a.pem", "", "/cfg"))
	assert.Equal(t, "a.pem", haproxyCertPath("a.pem", "", ""))
}

// Synthetic: a systemd unit starting haproxy in /srv/lb, a configuration
// using default-path and crt-base, and a server-template backend.
func TestHaproxyConfigDefaultPathAndServerTemplate(t *testing.T) {
	rt, _ := mockRuntime(t, debianPlatform, map[string]string{
		"/lib/systemd/system/haproxy.service": `[Service]
WorkingDirectory=/srv/lb
ExecStart=/usr/sbin/haproxy -Ws -f /etc/haproxy/haproxy.cfg -f /etc/haproxy/conf.d -p /run/haproxy.pid
`,
		"/etc/haproxy/haproxy.cfg": `global
    default-path config
    crt-base certs
frontend www
    bind :443 ssl crt site.pem
backend app
    server-template app 2 app.internal:8080 check
`,
		"/etc/haproxy/conf.d/10-api.cfg": `global
    default-path current
frontend api
    bind :8443 ssl crt api.pem
`,
	}, nil)
	o, err := NewResource(rt, "haproxy.config", map[string]*llx.RawData{})
	require.NoError(t, err)
	conf := o.(*mqlHaproxyConfig)

	// The files certificates reads: crt-base certs resolves under the
	// configuration's directory for the first, and under default-path
	// current, under the directory the unit starts haproxy in for the
	// second.
	frontends := conf.GetFrontends()
	require.NoError(t, frontends.Error)
	require.Len(t, frontends.Data, 2)
	var files []string
	for _, f := range frontends.Data {
		binds := f.(*mqlHaproxyConfigFrontend).GetBinds()
		require.NoError(t, binds.Error)
		require.Len(t, binds.Data, 1)
		b := binds.Data[0].(*mqlHaproxyConfigBind)
		got, err := haproxyBindCertFiles(&afero.Afero{Fs: afero.NewMemMapFs()}, b.args, b.bases.crt, b.bases.dir)
		require.NoError(t, err)
		files = append(files, got...)
	}
	assert.Equal(t, []string{"/etc/haproxy/certs/site.pem", "/srv/lb/certs/api.pem"}, files)

	backends := conf.GetBackends()
	require.NoError(t, backends.Error)
	require.Len(t, backends.Data, 1)
	servers := backends.Data[0].(*mqlHaproxyConfigBackend).GetServers()
	require.NoError(t, servers.Error)
	var names []string
	for _, sv := range servers.Data {
		names = append(names, sv.(*mqlHaproxyConfigServer).GetName().Data)
	}
	assert.Equal(t, []string{"app1", "app2"}, names)
}
