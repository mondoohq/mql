// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/fs"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/utils/syncx"
)

func readDockerDaemonFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "docker-daemon", name))
	require.NoError(t, err)
	return string(b)
}

func TestParseDockerDaemonJSON(t *testing.T) {
	t.Run("full Linux example from the dockerd reference", func(t *testing.T) {
		// docs/reference/dockerd.md in docker/cli; `dockerd --validate`
		// accepts every key and stops only at the empty TLS file paths
		cfg, err := parseDockerDaemonJSON(readDockerDaemonFixture(t, "docs-linux.json"))
		require.NoError(t, err)

		assert.False(t, dockerBool(cfg, "icc", true))
		assert.True(t, dockerBool(cfg, "live-restore", false))
		assert.False(t, dockerBool(cfg, "userland-proxy", true))
		assert.False(t, dockerBool(cfg, "iptables", true))
		assert.False(t, dockerBool(cfg, "ip-forward", true))
		assert.False(t, dockerBool(cfg, "selinux-enabled", true))
		assert.Equal(t, "json-file", dockerString(cfg, "log-driver", ""))
		// set to "", which dockerd treats as unset
		assert.Equal(t, "builtin", dockerString(cfg, "seccomp-profile", "builtin"))
		assert.Equal(t, "info", dockerString(cfg, "log-level", "info"))
		assert.Equal(t, "/var/lib/docker", dockerString(cfg, "data-root", "/var/lib/docker"))
		assert.Equal(t, "runc", dockerString(cfg, "default-runtime", ""))

		tls, verify := dockerTLS(cfg)
		assert.True(t, tls)
		assert.True(t, verify)

		// "hosts": [] listens on the default socket
		assert.Equal(t, []any{"unix:///var/run/docker.sock"}, dockerHosts(cfg, dockerdLinux.host))

		assert.Equal(t, map[string]any{
			"cc-runtime": "/usr/bin/cc-runtime",
			"custom":     "/usr/local/bin/my-runc-replacement",
		}, dockerRuntimes(cfg))

		assert.Equal(t, []dockerUlimit{{name: "nofile", soft: 64000, hard: 64000}}, dockerUlimits(cfg))
		assert.Equal(t, "10m", cfg["log-opts"].(map[string]any)["max-size"])
	})

	t.Run("empty file", func(t *testing.T) {
		cfg, err := parseDockerDaemonJSON("  \n")
		require.NoError(t, err)
		assert.Empty(t, cfg)
	})

	t.Run("malformed", func(t *testing.T) {
		_, err := parseDockerDaemonJSON(`{"icc": false,}`)
		assert.Error(t, err)
	})
}

func TestDockerDaemonDefaults(t *testing.T) {
	// nothing configured: what dockerd uses
	cfg := map[string]any{}
	assert.True(t, dockerBool(cfg, "icc", true))
	assert.Equal(t, []any{"unix:///var/run/docker.sock"}, dockerHosts(cfg, dockerdLinux.host))
	tls, verify := dockerTLS(cfg)
	assert.False(t, tls)
	assert.False(t, verify)
	assert.Empty(t, dockerRuntimes(cfg))
	assert.Empty(t, dockerUlimits(cfg))
	assert.Empty(t, dockerStringList(cfg["insecure-registries"]))
}

func TestDockerTLS(t *testing.T) {
	cases := []struct {
		name           string
		cfg            map[string]any
		tls, tlsVerify bool
	}{
		{"none", map[string]any{}, false, false},
		// dockerd copies tls into an unset tlsverify (cmd/dockerd/daemon.go:
		// "if conf.TLSVerify == nil && conf.TLS != nil"); verified live on
		// docker:29-dind started with --tls alone, which answers a client
		// without a certificate with "tlsv13 alert certificate required"
		{"tls alone verifies", map[string]any{"tls": true}, true, true},
		{"tls off", map[string]any{"tls": false}, false, false},
		{"tlsverify", map[string]any{"tlsverify": true}, true, true},
		// any tlsverify setting turns TLS on, even false
		{"tlsverify false", map[string]any{"tlsverify": false}, true, false},
		{"tlsverify false wins over tls false", map[string]any{"tls": false, "tlsverify": false}, true, false},
		{"tls without verification", map[string]any{"tls": true, "tlsverify": false}, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tls, verify := dockerTLS(c.cfg)
			assert.Equal(t, c.tls, tls)
			assert.Equal(t, c.tlsVerify, verify)
		})
	}
}

func TestDockerUlimitsKeyCase(t *testing.T) {
	// dockerd decodes with encoding/json, which matches keys regardless of case
	cfg, err := parseDockerDaemonJSON(`{"default-ulimits": {
		"nproc": {"name": "nproc", "soft": 2048, "hard": 4096},
		"core": {"Name": "core", "Soft": -1, "Hard": -1}}}`)
	require.NoError(t, err)
	assert.Equal(t, []dockerUlimit{
		{name: "core", soft: -1, hard: -1},
		{name: "nproc", soft: 2048, hard: 4096},
	}, dockerUlimits(cfg))
}

func TestDockerRuntimesShim(t *testing.T) {
	// a runtime with its own shim names a runtimeType instead of a path
	// (dockerd reference, "Configure containerd shims")
	cfg, err := parseDockerDaemonJSON(`{"runtimes": {"gvisor": {"runtimeType": "io.containerd.runsc.v1"}}}`)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"gvisor": "io.containerd.runsc.v1"}, dockerRuntimes(cfg))
}

func TestParseDockerdCommandLine(t *testing.T) {
	t.Run("docker:29-dind with TLS", func(t *testing.T) {
		// /proc/<pid>/cmdline of dockerd in docker:29-dind, started with extra flags
		c := parseDockerdCommandLine(strings.TrimSpace(readDockerDaemonFixture(t, "dind-tls.cmdline")))
		assert.Equal(t, "", c.configFile)
		s := c.settings
		assert.Equal(t, []any{"unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"}, s["hosts"])
		assert.Equal(t, true, s["tlsverify"])
		assert.Equal(t, "/certs/server/ca.pem", s["tlscacert"])
		assert.Equal(t, "/certs/server/cert.pem", s["tlscert"])
		assert.Equal(t, "/certs/server/key.pem", s["tlskey"])
		assert.Equal(t, false, s["icc"])
		assert.Equal(t, true, s["live-restore"])
		assert.Equal(t, false, s["userland-proxy"])
		assert.Equal(t, map[string]any{"max-size": "10m", "max-file": "3"}, s["log-opts"])
		assert.Equal(t, []any{"myreg.example:5000"}, s["insecure-registries"])
		assert.Equal(t, []dockerUlimit{{name: "nofile", soft: 1024, hard: 2048}}, dockerUlimits(s))

		tls, verify := dockerTLS(s)
		assert.True(t, tls)
		assert.True(t, verify)
	})

	t.Run("docker:29-dind without TLS", func(t *testing.T) {
		// DOCKER_TLS_CERTDIR= : a TCP listener with no TLS at all
		c := parseDockerdCommandLine(strings.TrimSpace(readDockerDaemonFixture(t, "dind-notls.cmdline")))
		assert.Equal(t, []any{"unix:///var/run/docker.sock", "tcp://0.0.0.0:2375"}, dockerHosts(c.settings, dockerdLinux.host))
		tls, verify := dockerTLS(c.settings)
		assert.False(t, tls)
		assert.False(t, verify)
	})

	t.Run("docker-ce systemd unit", func(t *testing.T) {
		// ExecStart of docker.service in the docker-ce packages
		c := parseDockerdCommandLine("/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock")
		assert.Equal(t, map[string]any{
			"hosts":      []any{"fd://"},
			"containerd": "/run/containerd/containerd.sock",
		}, c.settings)
	})

	t.Run("config file, short flags and false booleans", func(t *testing.T) {
		c := parseDockerdCommandLine("/usr/bin/dockerd --config-file /srv/docker/daemon.json " +
			"-H unix:///run/docker.sock -Htcp://127.0.0.1:2376 -H=tcp://10.0.0.1:2376 " +
			"--tlsverify=false -D --selinux-enabled -s overlay2 --icc=0 " +
			"--add-runtime nvidia=/usr/bin/nvidia-container-runtime " +
			"--feature containerd-snapshotter --feature cdi=false " +
			"--dns 1.1.1.1,8.8.8.8 --dns 9.9.9.9 --default-ulimit nproc=512 --mtu 1400")
		assert.Equal(t, "/srv/docker/daemon.json", c.configFile)
		s := c.settings
		assert.Equal(t, []any{"unix:///run/docker.sock", "tcp://127.0.0.1:2376", "tcp://10.0.0.1:2376"}, s["hosts"])
		assert.Equal(t, false, s["tlsverify"])
		assert.Equal(t, true, s["debug"])
		assert.Equal(t, true, s["selinux-enabled"])
		assert.Equal(t, "overlay2", s["storage-driver"])
		assert.Equal(t, false, s["icc"])
		assert.Equal(t, map[string]any{"nvidia": "/usr/bin/nvidia-container-runtime"}, dockerRuntimes(s))
		assert.Equal(t, map[string]any{"containerd-snapshotter": true, "cdi": false}, s["features"])
		assert.Equal(t, []any{"1.1.1.1", "8.8.8.8", "9.9.9.9"}, s["dns"])
		assert.Equal(t, []dockerUlimit{{name: "nproc", soft: 512, hard: 512}}, dockerUlimits(s))
		assert.Equal(t, float64(1400), s["mtu"])
		assert.NotContains(t, s, "config-file")

		tls, verify := dockerTLS(s)
		assert.True(t, tls)
		assert.False(t, verify)
	})

	t.Run("a boolean flag never takes the next word", func(t *testing.T) {
		c := parseDockerdCommandLine("dockerd --tlsverify --tlscacert /etc/docker/ca.pem")
		assert.Equal(t, true, c.settings["tlsverify"])
		assert.Equal(t, "/etc/docker/ca.pem", c.settings["tlscacert"])
	})

	t.Run("combined short booleans", func(t *testing.T) {
		c := parseDockerdCommandLine("dockerd -DH unix:///var/run/docker.sock")
		assert.Equal(t, true, c.settings["debug"])
		assert.Equal(t, []any{"unix:///var/run/docker.sock"}, c.settings["hosts"])
	})
}

func TestMergeDockerDaemonConfig(t *testing.T) {
	// /etc/docker/daemon.json and command line of the docker:29-dind container
	// verified live: dockerd started with both and reported their union
	file, err := parseDockerDaemonJSON(readDockerDaemonFixture(t, "dind.json"))
	require.NoError(t, err)
	flags := parseDockerdCommandLine(strings.TrimSpace(readDockerDaemonFixture(t, "dind-tls.cmdline"))).settings

	cfg := mergeDockerDaemonConfig(file, flags)
	assert.True(t, dockerBool(cfg, "no-new-privileges", false))
	assert.Equal(t, "unconfined", dockerString(cfg, "seccomp-profile", "builtin"))
	assert.Equal(t, []any{"https://mirror.gcr.io"}, dockerStringList(cfg["registry-mirrors"]))
	assert.False(t, dockerBool(cfg, "icc", true))
	assert.True(t, dockerBool(cfg, "live-restore", false))

	// SUSE's docker.service adds the oci runtime on the command line. With a
	// runtime in daemon.json as well, dockerd 29.4 on SLES 15 SP7 started and
	// `docker info` listed both, crun and oci, besides the built-in runc.
	file, err = parseDockerDaemonJSON(readDockerDaemonFixture(t, "sles15-hardened.json"))
	require.NoError(t, err)
	flags = parseDockerdCommandLine(strings.TrimSpace(readDockerDaemonFixture(t, "sles15.cmdline"))).settings
	cfg = mergeDockerDaemonConfig(file, flags)
	assert.Equal(t, map[string]any{"crun": "/usr/libexec/crio/crun", "oci": "/usr/sbin/runc"}, dockerRuntimes(cfg))
	cfg = mergeDockerDaemonConfig(map[string]any{}, flags)
	assert.Equal(t, map[string]any{"oci": "/usr/sbin/runc"}, dockerRuntimes(cfg), "the flag's runtime alone")

	// dockerd refuses to start with a setting in both; should one still
	// appear in both, the file's value is the one reported
	cfg = mergeDockerDaemonConfig(map[string]any{"icc": true}, map[string]any{"icc": false, "debug": true})
	assert.Equal(t, true, cfg["icc"])
	assert.Equal(t, true, cfg["debug"])
}

func TestIsDockerdExecutable(t *testing.T) {
	assert.True(t, isDockerdExecutable("/usr/bin/dockerd"))
	assert.True(t, isDockerdExecutable(`C:\Program Files\Docker\dockerd.exe`))
	assert.True(t, isDockerdExecutable(`C:\Program Files\Docker\Docker\resources\DOCKERD.EXE`))
	assert.True(t, isDockerdExecutable("dockerd"))
	assert.False(t, isDockerdExecutable("/usr/bin/dockerd-rootless.sh"))
	assert.False(t, isDockerdExecutable(`C:\Program Files\Docker\docker.exe`))
	assert.False(t, isDockerdExecutable("/usr/bin/containerd"))
}

func dockerDaemonTestRuntime(t *testing.T, family []string, files map[string]string) *plugin.Runtime {
	t.Helper()
	mfs := afero.NewMemMapFs()
	for p, content := range files {
		writeMemFSFile(t, mfs, p, []byte(content))
	}
	asset := &inventory.Asset{Platform: &inventory.Platform{Name: family[0], Family: family}}
	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, asset, "", nil, mfs)
	require.NoError(t, err)
	return &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &providerCallbacks{},
	}
}

func newTestDockerDaemon(t *testing.T, rt *plugin.Runtime) *mqlDockerDaemon {
	t.Helper()
	r, err := NewResource(rt, "docker.daemon", map[string]*llx.RawData{})
	require.NoError(t, err)
	return r.(*mqlDockerDaemon)
}

// Without a dockerd on the target, dockerd's defaults say nothing about it:
// no listener, no default setting, while the configuration file it would
// read is still named.
func TestDockerDaemonNotInstalled(t *testing.T) {
	for name, family := range map[string][]string{
		"linux":   {"debian", "linux", "unix"},
		"windows": {"windows"},
	} {
		t.Run(name, func(t *testing.T) {
			d := newTestDockerDaemon(t, dockerDaemonTestRuntime(t, family, nil))

			hosts := d.GetHosts()
			require.NoError(t, hosts.Error)
			assert.True(t, hosts.IsNull())
			assert.Nil(t, hosts.Data)

			icc := d.GetIcc()
			require.NoError(t, icc.Error)
			assert.True(t, icc.IsNull())
			assert.True(t, d.GetTlsVerify().IsNull())
			assert.True(t, d.GetDataRoot().IsNull())
			assert.True(t, d.GetLogDriver().IsNull())

			cf := d.GetConfigFile()
			require.NoError(t, cf.Error)
			assert.Equal(t, dockerdPlatformFor(family[0]).configFile, cf.Data.Path.Data)
		})
	}
}

func TestDockerDaemonWindowsDefaults(t *testing.T) {
	rt := dockerDaemonTestRuntime(t, []string{"windows"}, map[string]string{
		`C:\Program Files\Docker\dockerd.exe`: "MZ",
	})
	d := newTestDockerDaemon(t, rt)
	assert.Equal(t, []any{"npipe:////./pipe/docker_engine"}, d.GetHosts().Data)
	assert.Equal(t, `C:\ProgramData\docker`, d.GetDataRoot().Data)
	assert.Equal(t, `C:\ProgramData\docker\config\daemon.json`, d.GetConfigFile().Data.Path.Data)
	icc := d.GetIcc()
	assert.False(t, icc.IsNull())
	assert.True(t, icc.Data)
}

func TestDockerDaemonConfigFileMeansInstalled(t *testing.T) {
	rt := dockerDaemonTestRuntime(t, []string{"windows"}, map[string]string{
		`C:\ProgramData\docker\config\daemon.json`: `{"hosts": ["tcp://0.0.0.0:2375"], "data-root": "D:\\docker"}`,
	})
	d := newTestDockerDaemon(t, rt)
	hosts := d.GetHosts()
	require.NoError(t, hosts.Error)
	assert.Equal(t, []any{"tcp://0.0.0.0:2375"}, hosts.Data)
	assert.Equal(t, `D:\docker`, d.GetDataRoot().Data)
	assert.False(t, d.GetTlsVerify().Data)
	assert.False(t, d.GetTlsVerify().IsNull())
}

func TestDockerDaemonLinuxBinaryMeansInstalled(t *testing.T) {
	rt := dockerDaemonTestRuntime(t, []string{"debian", "linux", "unix"}, map[string]string{
		"/usr/bin/dockerd": "ELF",
	})
	d := newTestDockerDaemon(t, rt)
	assert.Equal(t, []any{"unix:///var/run/docker.sock"}, d.GetHosts().Data)
	assert.Equal(t, "/var/lib/docker", d.GetDataRoot().Data)
}

func TestSelinuxLabelsContainers(t *testing.T) {
	// Synthetic: the modes selinux.mode reports; no target showed the last one.
	for mode, want := range map[string]bool{
		"enforcing":  true,
		"permissive": true,
		"disabled":   false,
		// a disk or image scan without /etc/selinux/config
		"": false,
	} {
		got, err := selinuxLabelsContainers(mode)
		require.NoError(t, err, mode)
		assert.Equal(t, want, got, mode)
	}
	_, err := selinuxLabelsContainers("unknown")
	assert.Error(t, err)
}

func TestDockerRemappedRoot(t *testing.T) {
	passwd := []byte("root:x:0:0:root:/root:/bin/bash\n" +
		"dockremap:x:499:499::/home/dockremap:/bin/false\n" +
		"builder:x:1001:1001::/home/builder:/bin/bash\n")

	tests := []struct {
		name           string
		dataRoot       string
		remap          string
		passwd         []byte
		subuid, subgid string
		want           string
		ok             bool
	}{
		{
			// Measured: SLES 15 SP5 docker 28.5/29.4, from the issue report:
			// "userns-remap": "default" and docker info's DockerRootDir.
			// The dockremap passwd entry's IDs are synthetic.
			name:     "default remaps to dockremap",
			dataRoot: "/var/lib/docker",
			remap:    "default",
			passwd:   passwd,
			subuid:   "dockremap:100000:65536\n",
			subgid:   "dockremap:100000:65536\n",
			want:     "/var/lib/docker/100000.100000",
			ok:       true,
		},
		{
			// Synthetic: dockerd creates dockremap when it is missing and
			// takes the ranges the files already grant the name.
			name:     "default before dockremap exists",
			dataRoot: "/var/lib/docker",
			remap:    "default",
			passwd:   []byte("root:x:0:0:root:/root:/bin/bash\n"),
			subuid:   "dockremap:100000:65536\n",
			subgid:   "dockremap:100000:65536\n",
			want:     "/var/lib/docker/100000.100000",
			ok:       true,
		},
		{
			// Synthetic: an explicit user, with different subuid and subgid starts
			name:     "explicit user",
			dataRoot: "/var/lib/docker",
			remap:    "builder",
			passwd:   passwd,
			subuid:   "dockremap:100000:65536\nbuilder:200000:65536\n",
			subgid:   "dockremap:100000:65536\nbuilder:300000:65536\n",
			want:     "/var/lib/docker/200000.300000",
			ok:       true,
		},
		{
			// Synthetic: the group part picks no range, the user's subgid
			// line decides the GID
			name:     "user and group",
			dataRoot: "/var/lib/docker",
			remap:    "builder:dockremap",
			passwd:   passwd,
			subuid:   "builder:200000:65536\n",
			subgid:   "dockremap:100000:65536\nbuilder:300000:65536\n",
			want:     "/var/lib/docker/200000.300000",
			ok:       true,
		},
		{
			// Synthetic: a numeric UID, with the subuid line keyed by UID
			name:     "numeric uid",
			dataRoot: "/var/lib/docker",
			remap:    "1001",
			passwd:   passwd,
			subuid:   "1001:500000:65536\n",
			subgid:   "builder:600000:65536\n",
			want:     "/var/lib/docker/500000.600000",
			ok:       true,
		},
		{
			// Synthetic: a custom data-root, written with a trailing slash
			name:     "custom data-root",
			dataRoot: "/srv/docker/",
			remap:    "default",
			passwd:   passwd,
			subuid:   "dockremap:100000:65536\n",
			subgid:   "dockremap:100000:65536\n",
			want:     "/srv/docker/100000.100000",
			ok:       true,
		},
		{
			// Synthetic: container root maps into the first range that holds
			// an ID; empty ranges and malformed lines are skipped
			name:     "first non-empty range",
			dataRoot: "/var/lib/docker",
			remap:    "builder",
			passwd:   passwd,
			subuid:   "# comment\nbuilder:150000:0\nbuilder:x:65536\nbuilder:200000:65536\nbuilder:400000:65536\n",
			subgid:   "builder:300000:65536\nbuilder:700000:65536\n",
			want:     "/var/lib/docker/200000.300000",
			ok:       true,
		},
		{
			// Synthetic: remapping to root leaves IDs unmapped
			name:     "root",
			dataRoot: "/var/lib/docker",
			remap:    "root",
			passwd:   passwd,
			want:     "/var/lib/docker/0.0",
			ok:       true,
		},
		{
			// Synthetic: dockerd refuses to start without a subuid range
			name:     "missing subuid entry",
			dataRoot: "/var/lib/docker",
			remap:    "builder",
			passwd:   passwd,
			subuid:   "dockremap:100000:65536\n",
			subgid:   "builder:300000:65536\n",
		},
		{
			name:     "missing subgid entry",
			dataRoot: "/var/lib/docker",
			remap:    "builder",
			passwd:   passwd,
			subuid:   "builder:200000:65536\n",
			subgid:   "dockremap:100000:65536\n",
		},
		{
			// Synthetic: an account that is not in /etc/passwd
			name:     "unknown user",
			dataRoot: "/var/lib/docker",
			remap:    "ghost",
			passwd:   passwd,
			subuid:   "ghost:200000:65536\n",
			subgid:   "ghost:200000:65536\n",
		},
		{
			name:     "too many parts",
			dataRoot: "/var/lib/docker",
			remap:    "builder:builder:x",
			passwd:   passwd,
			subuid:   "builder:200000:65536\n",
			subgid:   "builder:200000:65536\n",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := dockerRemappedRoot(tc.dataRoot, tc.remap, tc.passwd, []byte(tc.subuid), []byte(tc.subgid))
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}

// Measured: SLES 15 SP5 docker 28.5/29.4, from the issue report. An AppArmor
// host (no /etc/selinux/config) whose daemon.json turns selinux-enabled on
// and remaps to the default user: dockerd labels nothing and keeps its state
// in /var/lib/docker/100000.100000. The passwd entry's IDs are synthetic.
func TestDockerDaemonSLESAppArmorUsernsRemap(t *testing.T) {
	rt := dockerDaemonTestRuntime(t, []string{"sles", "suse", "linux", "unix"}, map[string]string{
		"/etc/docker/daemon.json": `{"selinux-enabled": true, "userns-remap": "default"}`,
		"/etc/passwd":             "root:x:0:0:root:/root:/bin/bash\ndockremap:x:499:499::/home/dockremap:/bin/false\n",
		"/etc/subuid":             "dockremap:100000:65536\n",
		"/etc/subgid":             "dockremap:100000:65536\n",
	})
	d := newTestDockerDaemon(t, rt)

	sel := d.GetSelinuxEnabled()
	require.NoError(t, sel.Error)
	assert.False(t, sel.IsNull())
	assert.False(t, sel.Data)

	root := d.GetDataRoot()
	require.NoError(t, root.Error)
	assert.Equal(t, "/var/lib/docker/100000.100000", root.Data)
}

// Synthetic: the same remap without a subordinate range leaves the directory
// unknown, which reads null rather than the unremapped data-root.
func TestDockerDaemonUsernsRemapWithoutSubuid(t *testing.T) {
	rt := dockerDaemonTestRuntime(t, []string{"debian", "linux", "unix"}, map[string]string{
		"/etc/docker/daemon.json": `{"userns-remap": "default", "data-root": "/srv/docker"}`,
		"/etc/passwd":             "root:x:0:0:root:/root:/bin/bash\n",
	})
	root := newTestDockerDaemon(t, rt).GetDataRoot()
	require.NoError(t, root.Error)
	assert.True(t, root.IsNull())
}

// Synthetic: selinux-enabled against the SELinux mode of a scanned disk, read
// from /etc/selinux/config.
func TestDockerDaemonSelinuxEnabled(t *testing.T) {
	for _, tc := range []struct {
		name, daemonJSON, selinuxConfig string
		want                            bool
	}{
		{"enforcing", `{"selinux-enabled": true}`, "SELINUX=enforcing\nSELINUXTYPE=targeted\n", true},
		{"permissive", `{"selinux-enabled": true}`, "SELINUX=permissive\nSELINUXTYPE=targeted\n", true},
		{"disabled", `{"selinux-enabled": true}`, "SELINUX=disabled\n", false},
		{"absent", `{"selinux-enabled": true}`, "", false},
		{"setting off", `{}`, "SELINUX=enforcing\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"/etc/docker/daemon.json": tc.daemonJSON}
			if tc.selinuxConfig != "" {
				files["/etc/selinux/config"] = tc.selinuxConfig
			}
			sel := newTestDockerDaemon(t, dockerDaemonTestRuntime(t, []string{"redhat", "linux", "unix"}, files)).GetSelinuxEnabled()
			require.NoError(t, sel.Error)
			assert.Equal(t, tc.want, sel.Data)
		})
	}
}

// dockerDesktopMacConn is a macOS filesystem that answers
// dockerDesktopUserCommand with userOut and no other command.
type dockerDesktopMacConn struct {
	*fs.FileSystemConnection
	userOut string
}

func (c *dockerDesktopMacConn) Capabilities() shared.Capabilities {
	return shared.Capability_File | shared.Capability_RunCommand
}

func (c *dockerDesktopMacConn) RunCommand(command string) (*shared.Command, error) {
	out, exit := "", 127
	if command == dockerDesktopUserCommand && c.userOut != "" {
		out, exit = c.userOut, 0
	}
	return &shared.Command{Command: command, Stdout: bytes.NewBufferString(out), Stderr: &bytes.Buffer{}, ExitStatus: exit}, nil
}

// dockerDesktopMacRuntime is a Mac with users alice (501) and bob (502).
func dockerDesktopMacRuntime(t *testing.T, userOut string, files map[string]string) *plugin.Runtime {
	t.Helper()
	mfs := afero.NewMemMapFs()
	for p, content := range files {
		writeMemFSFile(t, mfs, p, []byte(content))
	}
	asset := &inventory.Asset{Platform: &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}}}
	base, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, asset, "", nil, mfs)
	require.NoError(t, err)
	rt := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: &dockerDesktopMacConn{FileSystemConnection: base, userOut: userOut},
		Callback:   &providerCallbacks{},
	}
	seedUsersCache(t, rt,
		&mqlUser{Name: plugin.TValue[string]{Data: "alice", State: plugin.StateIsSet}, Home: plugin.TValue[string]{Data: "/Users/alice", State: plugin.StateIsSet}, Uid: plugin.TValue[int64]{Data: 501, State: plugin.StateIsSet}},
		&mqlUser{Name: plugin.TValue[string]{Data: "bob", State: plugin.StateIsSet}, Home: plugin.TValue[string]{Data: "/Users/bob", State: plugin.StateIsSet}, Uid: plugin.TValue[int64]{Data: 502, State: plugin.StateIsSet}},
	)
	return rt
}

// Synthetic: ps and stat output in the shape a macOS 27.2 VM printed,
// 2026-12-05 (the VM ran no Docker Desktop).
const (
	dockerDesktopNotRunning = "    0 /sbin/launchd\n  501 /System/Library/CoreServices/Finder.app/Contents/MacOS/Finder\n---\n"
	dockerDesktopRunByBob   = "    0 /sbin/launchd\n  502 /Applications/Docker.app/Contents/MacOS/com.docker.backend\n---\n501\n"
)

func TestDockerDaemonDockerDesktopMac(t *testing.T) {
	// Measured: the daemon.json planted for Docker Desktop on a macOS 27.2
	// VM, 2026-12-05. Synthetic: alice, logged in at the console, runs it;
	// bob's file must not shadow hers.
	rt := dockerDesktopMacRuntime(t, dockerDesktopNotRunning+"501\n", map[string]string{
		"/Users/alice/.docker/daemon.json": `{"insecure-registries":["10.0.0.5:5000"],"experimental":true,"icc":true,"userland-proxy":true}`,
		"/Users/bob/.docker/daemon.json":   `{}`,
	})
	d := newTestDockerDaemon(t, rt)
	assert.Equal(t, "/Users/alice/.docker/daemon.json", d.GetConfigFile().Data.Path.Data)
	regs := d.GetInsecureRegistries()
	require.NoError(t, regs.Error)
	assert.Equal(t, []any{"10.0.0.5:5000"}, regs.Data)
	// dockerd runs in Docker Desktop's Linux VM and keeps its Linux defaults
	assert.Equal(t, []any{"unix:///var/run/docker.sock"}, d.GetHosts().Data)
	assert.Equal(t, "/var/lib/docker", d.GetDataRoot().Data)
}

// Synthetic: a backend runs for bob while alice is logged in; which file
// applies is unknown, so neither is read.
func TestDockerDaemonDockerDesktopMacBackendDisagrees(t *testing.T) {
	rt := dockerDesktopMacRuntime(t, dockerDesktopRunByBob, map[string]string{
		dockerDesktopMacBackend:            "Mach-O",
		"/Users/alice/.docker/daemon.json": `{}`,
		"/Users/bob/.docker/daemon.json":   `{"insecure-registries":["192.0.2.1:5000"]}`,
	})
	d := newTestDockerDaemon(t, rt)
	assert.True(t, d.GetConfigFile().IsNull())
	assert.Error(t, d.GetInsecureRegistries().Error)
}

func TestDockerDaemonDockerDesktopMacWithoutConfig(t *testing.T) {
	// Synthetic: Docker Desktop installed, Docker Engine settings never edited.
	rt := dockerDesktopMacRuntime(t, dockerDesktopNotRunning+"501\n", map[string]string{
		dockerDesktopMacBackend:   "Mach-O",
		"/etc/docker/daemon.json": `{"insecure-registries":["192.0.2.1:5000"]}`,
	})
	d := newTestDockerDaemon(t, rt)
	assert.Equal(t, "/Users/alice/.docker/daemon.json", d.GetConfigFile().Data.Path.Data)
	regs := d.GetInsecureRegistries()
	require.NoError(t, regs.Error)
	assert.Empty(t, regs.Data, "/etc/docker/daemon.json is not Docker Desktop's")
	icc := d.GetIcc()
	require.NoError(t, icc.Error)
	assert.False(t, icc.IsNull())
	assert.True(t, icc.Data)
}

// Nobody at the console and no backend running: whose configuration applies
// is unknown, and another user's file is no answer.
func TestDockerDaemonDockerDesktopMacUserUnknown(t *testing.T) {
	rt := dockerDesktopMacRuntime(t, dockerDesktopNotRunning+"0\n", map[string]string{
		dockerDesktopMacBackend:          "Mach-O",
		"/Users/bob/.docker/daemon.json": `{}`,
	})
	d := newTestDockerDaemon(t, rt)
	assert.True(t, d.GetConfigFile().IsNull())
	assert.Error(t, d.GetInsecureRegistries().Error)
	assert.Error(t, d.GetIcc().Error)
}

func TestDockerDaemonMacWithoutDockerDesktop(t *testing.T) {
	d := newTestDockerDaemon(t, dockerDesktopMacRuntime(t, dockerDesktopNotRunning+"501\n", nil))
	assert.True(t, d.GetIcc().IsNull())
	assert.True(t, d.GetHosts().IsNull())
	regs := d.GetInsecureRegistries()
	require.NoError(t, regs.Error)
	assert.Empty(t, regs.Data)
}

func TestParseDockerDesktopUser(t *testing.T) {
	homes := map[int64]string{501: "/Users/alice", 502: "/Users/bob"}
	const (
		launchd   = "    0 /sbin/launchd\n"
		bobSystem = "  502 /Applications/Docker.app/Contents/MacOS/com.docker.backend\n"
		bobHome   = "  502 /Users/bob/Applications/Docker.app/Contents/MacOS/com.docker.backend\n"
		alice     = "  501 /Applications/Docker.app/Contents/MacOS/com.docker.backend\n"
	)
	for _, tc := range []struct {
		name string
		out  string
		uid  int64
		ok   bool
	}{
		{"console user", dockerDesktopNotRunning + "501\n", 501, true},
		{"console user confirmed by backend", launchd + alice + "---\n501\n", 501, true},
		{"backend owner without console user", dockerDesktopRunByBob[:strings.Index(dockerDesktopRunByBob, "---")] + "---\n0\n", 502, true},
		{"backend in own home", launchd + bobHome + "---\n0\n", 502, true},
		{"login window, no backend", dockerDesktopNotRunning + "0\n", -1, false},
		{"backend disagrees with console user", dockerDesktopRunByBob, -1, false},
		{"backends of two users", launchd + alice + bobSystem + "---\n501\n", -1, false},
		{"decoy name elsewhere", launchd + "  502 /tmp/com.docker.backend\n---\n501\n", 501, true},
		{"decoy in another user's home", launchd + "  502 /Users/alice/Applications/Docker.app/Contents/MacOS/com.docker.backend\n---\n0\n", -1, false},
		{"no output", "", -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uid, ok := parseDockerDesktopUser(tc.out, homes)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.uid, uid)
		})
	}
}

// docker.socket of docker-ce 5:29.9.3-1~ubuntu.24.04~noble, the unit
// docker.service's `dockerd -H fd://` takes its socket from.
// Measured: /usr/lib/systemd/system/docker.socket on Ubuntu 24.04.5, 2026-12-08.
const dockerSocketUnitUbuntu = `[Unit]
Description=Docker Socket for the API

[Socket]
# If /var/run is not implemented as a symlink to /run, you may need to
# specify ListenStream=/var/run/docker.sock instead.
ListenStream=/run/docker.sock
SocketMode=0660
SocketUser=root
SocketGroup=docker

[Install]
WantedBy=sockets.target
`

func TestDockerSocketPaths(t *testing.T) {
	unit := func() ([]string, error) { return []string{"/run/docker.sock"}, nil }
	noUnit := func() ([]string, error) { return nil, errors.New("no docker.socket unit") }
	tests := []struct {
		name  string
		hosts []any
		unit  func() ([]string, error)
		want  []string
		err   bool
	}{
		// Measured: docker-ce 29.9.3 on Ubuntu 24.04.5, 2026-12-08, no
		// daemon.json and no -H: dockerd logged "API listen on
		// /var/run/docker.sock" and `stat` showed a socket 0660 root:docker.
		// hosts reports the default listener then.
		{name: "default listener", hosts: []any{"unix:///var/run/docker.sock"}, unit: noUnit, want: []string{"/var/run/docker.sock"}},
		// Measured: same host, `dockerd -H unix://` logged "API listen on
		// /var/run/docker.sock".
		{name: "bare unix://", hosts: []any{"unix://"}, unit: noUnit, want: []string{"/var/run/docker.sock"}},
		// Measured: same host, `dockerd -H tcp://127.0.0.1:2375` listened on
		// TCP only and created no /run/docker.sock.
		{name: "tcp only", hosts: []any{"tcp://127.0.0.1:2375"}, unit: noUnit, want: []string{}},
		// Synthetic: a socket and a TCP listener; the TCP entry is no file.
		{name: "unix and tcp", hosts: []any{"unix:///a.sock", "tcp://0.0.0.0:2375"}, unit: noUnit, want: []string{"/a.sock"}},
		// Synthetic: ssh:// and npipe:// are not files either.
		{name: "ssh and npipe", hosts: []any{"ssh://me@host", "npipe:////./pipe/docker_engine"}, unit: noUnit, want: []string{}},
		// Measured: docker.service of docker-ce 29.9.3 runs `dockerd -H fd://`.
		{name: "socket activation", hosts: []any{"fd://"}, unit: unit, want: []string{"/run/docker.sock"}},
		// Synthetic: fd:// and the same path named twice list it once.
		{name: "duplicates", hosts: []any{"fd://", "unix:///run/docker.sock", "fd://3"}, unit: unit, want: []string{"/run/docker.sock"}},
		// Synthetic: fd:// without its unit is not an empty list.
		{name: "fd:// without unit", hosts: []any{"fd://"}, unit: noUnit, err: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := dockerSocketPaths(tc.hosts, tc.unit)
			if tc.err {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// socketFs is a filesystem on which the files at the paths in sockets are
// unix sockets and the paths in links are symlinks.
type socketFs struct {
	afero.Fs
	sockets []string
	links   map[string]string
}

type socketFileInfo struct{ os.FileInfo }

func (i socketFileInfo) Mode() os.FileMode { return i.FileInfo.Mode() | os.ModeSocket }

func (f *socketFs) Stat(name string) (os.FileInfo, error) {
	info, err := f.Fs.Stat(name)
	if err == nil && slices.Contains(f.sockets, name) {
		return socketFileInfo{info}, nil
	}
	return info, err
}

func (f *socketFs) ReadlinkIfPossible(name string) (string, error) {
	if target, ok := f.links[name]; ok {
		return target, nil
	}
	return "", &os.PathError{Op: "readlink", Path: name, Err: os.ErrInvalid}
}

// socketTestFs returns a filesystem with the given files, on which every
// path in sockets is a unix socket.
func socketTestFs(t *testing.T, files map[string]string, sockets ...string) *socketFs {
	t.Helper()
	mfs := afero.NewMemMapFs()
	for p, content := range files {
		writeMemFSFile(t, mfs, p, []byte(content))
	}
	for _, p := range sockets {
		writeMemFSFile(t, mfs, p, nil)
	}
	return &socketFs{Fs: mfs, sockets: sockets}
}

func socketPaths(list []any) []string {
	res := []string{}
	for _, f := range list {
		res = append(res, f.(*mqlFile).Path.Data)
	}
	return res
}

func TestSocketFile(t *testing.T) {
	// Measured: a unix socket and a regular file this test creates on the
	// machine it runs on, read through a filesystem connection
	dir, err := os.MkdirTemp("", "sock")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "a.sock"))
	if err != nil {
		t.Skipf("cannot create a unix socket here: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	require.NoError(t, os.WriteFile(filepath.Join(dir, "file"), nil, 0o600))
	rt := memFSRuntimeOn(t, afero.NewBasePathFs(afero.NewOsFs(), dir),
		&inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux", "unix"}})

	f, err := socketFile(rt, "/a.sock")
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "/a.sock", f.Path.Data)

	f, err = socketFile(rt, "/file")
	require.NoError(t, err)
	assert.Nil(t, f, "a regular file is not a socket")

	f, err = socketFile(rt, "/missing")
	require.NoError(t, err)
	assert.Nil(t, f)

	// Synthetic: a relative path names no file the scan can find
	_, err = socketFile(rt, "docker.sock")
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}

func TestDockerDaemonSockets(t *testing.T) {
	linux := []string{"ubuntu", "debian", "linux", "unix"}
	platform := &inventory.Platform{Name: "ubuntu", Family: linux}
	daemonOn := func(t *testing.T, fsys afero.Fs) *mqlDockerDaemon {
		return newTestDockerDaemon(t, memFSRuntimeOn(t, fsys, platform))
	}
	// Synthetic: the unit Docker's packages ship, reduced to what starts dockerd
	const service = "[Service]\nExecStart=/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock\n"

	t.Run("default socket", func(t *testing.T) {
		// Synthetic layout of the measured default: dockerd installed, no
		// daemon.json, the socket at /var/run/docker.sock
		d := daemonOn(t, socketTestFs(t, map[string]string{"/usr/bin/dockerd": "ELF"}, "/var/run/docker.sock"))
		socks := d.GetSockets()
		require.NoError(t, socks.Error)
		assert.Equal(t, []string{"/var/run/docker.sock"}, socketPaths(socks.Data))
	})

	t.Run("a regular file is no socket", func(t *testing.T) {
		// Synthetic: a file left at the socket's path is not listened on
		d := daemonOn(t, socketTestFs(t, map[string]string{
			"/usr/bin/dockerd":     "ELF",
			"/var/run/docker.sock": "",
		}))
		socks := d.GetSockets()
		require.NoError(t, socks.Error)
		assert.False(t, socks.IsNull())
		assert.Empty(t, socks.Data)
	})

	t.Run("one entry per socket", func(t *testing.T) {
		// Synthetic: /var/run links to /run, and the socket is configured
		// under both names
		fsys := socketTestFs(t, map[string]string{
			"/usr/bin/dockerd":        "ELF",
			"/etc/docker/daemon.json": `{"hosts": ["unix:///var/run/docker.sock", "unix:///run/docker.sock"]}`,
		}, "/run/docker.sock")
		fsys.links = map[string]string{"/var/run": "/run"}
		socks := daemonOn(t, fsys).GetSockets()
		require.NoError(t, socks.Error)
		assert.Equal(t, []string{"/run/docker.sock"}, socketPaths(socks.Data))
	})

	t.Run("socket activation", func(t *testing.T) {
		// Synthetic: hosts names fd://, and two socket units activate
		// docker.service, one by its name and one with Service=. A third
		// unit activates another service.
		d := daemonOn(t, socketTestFs(t, map[string]string{
			"/usr/bin/dockerd":                        "ELF",
			"/etc/docker/daemon.json":                 `{"hosts": ["fd://", "tcp://0.0.0.0:2375"]}`,
			"/usr/lib/systemd/system/docker.socket":   dockerSocketUnitUbuntu,
			"/etc/systemd/system/docker-extra.socket": "[Socket]\nListenStream=/run/docker-extra.sock\nListenStream=2376\nService=docker.service\n",
			"/etc/systemd/system/other.socket":        "[Socket]\nListenStream=/run/other.sock\n",
		}, "/run/docker.sock", "/run/docker-extra.sock", "/run/other.sock"))
		socks := d.GetSockets()
		require.NoError(t, socks.Error)
		assert.ElementsMatch(t, []string{"/run/docker.sock", "/run/docker-extra.sock"}, socketPaths(socks.Data))
	})

	t.Run("stopped with the socket unit active", func(t *testing.T) {
		// Synthetic: no dockerd runs and no daemon.json sets hosts, so hosts
		// is the -H fd:// of docker.service, and the socket systemd holds
		// for docker.socket is listed
		d := daemonOn(t, socketTestFs(t, map[string]string{
			"/usr/bin/dockerd":                       "ELF",
			"/usr/lib/systemd/system/docker.service": service,
			"/usr/lib/systemd/system/docker.socket":  strings.Replace(dockerSocketUnitUbuntu, "ListenStream=/run/docker.sock", "ListenStream=/run/docker-moved.sock", 1),
		}, "/run/docker-moved.sock"))
		hosts := d.GetHosts()
		require.NoError(t, hosts.Error)
		assert.Equal(t, []any{"fd://"}, hosts.Data)
		socks := d.GetSockets()
		require.NoError(t, socks.Error)
		assert.Equal(t, []string{"/run/docker-moved.sock"}, socketPaths(socks.Data))
	})

	t.Run("stopped with the socket unit stopped", func(t *testing.T) {
		// Synthetic: the same units with no socket on disk
		d := daemonOn(t, socketTestFs(t, map[string]string{
			"/usr/bin/dockerd":                       "ELF",
			"/usr/lib/systemd/system/docker.service": service,
			"/usr/lib/systemd/system/docker.socket":  dockerSocketUnitUbuntu,
		}))
		socks := d.GetSockets()
		require.NoError(t, socks.Error)
		assert.False(t, socks.IsNull())
		assert.Empty(t, socks.Data)
	})

	t.Run("a drop-in replaces the hosts of the unit", func(t *testing.T) {
		// Synthetic: a drop-in makes dockerd listen on TCP only, and the
		// configuration file wins over neither, as it sets no hosts
		d := daemonOn(t, socketTestFs(t, map[string]string{
			"/usr/bin/dockerd":                                 "ELF",
			"/etc/docker/daemon.json":                          `{"icc": false}`,
			"/usr/lib/systemd/system/docker.service":           service,
			"/etc/systemd/system/docker.service.d/listen.conf": "[Service]\nExecStart=\nExecStart=/usr/bin/dockerd -H tcp://127.0.0.1:2375\n",
		}))
		hosts := d.GetHosts()
		require.NoError(t, hosts.Error)
		assert.Equal(t, []any{"tcp://127.0.0.1:2375"}, hosts.Data)
		socks := d.GetSockets()
		require.NoError(t, socks.Error)
		assert.Empty(t, socks.Data)
	})

	t.Run("the configuration file sets the hosts", func(t *testing.T) {
		// Synthetic: hosts in daemon.json are the ones reported, whatever
		// the unit's command line names
		d := daemonOn(t, socketTestFs(t, map[string]string{
			"/usr/bin/dockerd":                       "ELF",
			"/etc/docker/daemon.json":                `{"hosts": ["unix:///run/custom.sock"]}`,
			"/usr/lib/systemd/system/docker.service": service,
		}, "/run/custom.sock"))
		socks := d.GetSockets()
		require.NoError(t, socks.Error)
		assert.Equal(t, []string{"/run/custom.sock"}, socketPaths(socks.Data))
	})

	t.Run("fd:// without a socket unit", func(t *testing.T) {
		// Synthetic: the sockets systemd would pass in are unknown, which is
		// not an empty list
		d := daemonOn(t, socketTestFs(t, map[string]string{
			"/etc/docker/daemon.json":          `{"hosts": ["fd://"]}`,
			"/etc/systemd/system/other.socket": "[Socket]\nListenStream=/run/other.sock\n",
		}, "/run/other.sock"))
		assert.ErrorIs(t, d.GetSockets().Error, llx.ErrNotFound)
	})

	t.Run("installed but not running", func(t *testing.T) {
		// Synthetic: a dockerd binary, no unit and no socket
		d := daemonOn(t, socketTestFs(t, map[string]string{"/usr/bin/dockerd": "ELF"}))
		socks := d.GetSockets()
		require.NoError(t, socks.Error)
		assert.False(t, socks.IsNull())
		assert.Empty(t, socks.Data)
	})

	t.Run("not installed", func(t *testing.T) {
		// Synthetic
		socks := daemonOn(t, socketTestFs(t, nil)).GetSockets()
		require.NoError(t, socks.Error)
		assert.True(t, socks.IsNull())
	})

	t.Run("socket cannot be checked", func(t *testing.T) {
		// Synthetic: a scan that may not stat the socket gets an error, not
		// an empty list
		fsys := socketTestFs(t, map[string]string{"/usr/bin/dockerd": "ELF"}, "/var/run/docker.sock")
		socks := daemonOn(t, &denyFs{Fs: fsys, deny: "/var/run/docker.sock"}).GetSockets()
		assert.ErrorIs(t, socks.Error, llx.ErrForbidden)
	})

	t.Run("windows without dockerd", func(t *testing.T) {
		// Synthetic: null like every other field, not an error
		socks := newTestDockerDaemon(t, dockerDaemonTestRuntime(t, []string{"windows"}, nil)).GetSockets()
		require.NoError(t, socks.Error)
		assert.True(t, socks.IsNull())
	})

	t.Run("windows with dockerd", func(t *testing.T) {
		// Synthetic: the named pipe dockerd listens on is not a file
		d := newTestDockerDaemon(t, dockerDaemonTestRuntime(t, []string{"windows"}, map[string]string{
			`C:\Program Files\Docker\dockerd.exe`: "MZ",
		}))
		socks := d.GetSockets()
		require.NoError(t, socks.Error)
		assert.False(t, socks.IsNull())
		assert.Empty(t, socks.Data)
	})
}

// Synthetic: settings that hold credentials next to ones that do not, with
// made-up values; no target showed this.
func TestRedactDockerSettings(t *testing.T) {
	const placeholderToken = "00000000-0000-0000-0000-000000000000"
	file, err := parseDockerDaemonJSON(`{
		"log-driver": "splunk",
		"log-opts": {
			"splunk-token": "` + placeholderToken + `",
			"splunk-url": "https://splunk.example.com:8088",
			"syslog-tls-key": "/etc/docker/syslog-key.pem",
			"max-size": "10m"
		},
		"proxies": {
			"http-proxy": "http://proxy-user:proxy-pass@proxy.example.com:3128",
			"https-proxy": "proxy-user:proxy-pass@proxy.example.com:3129",
			"no-proxy": "*.test.example.com,.example.org"
		},
		"registry-mirrors": ["https://mirror-user:mirror-pass@mirror.example.com", "https://mirror.gcr.io"],
		"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"],
		"insecure-registries": ["10.0.0.5:5000"],
		"default-ulimits": {"nofile": {"Name": "nofile", "Hard": 64000, "Soft": 64000}},
		"tlskey": "/etc/docker/key.pem",
		"icc": false
	}`)
	require.NoError(t, err)

	cfg := redactDockerSettings(mergeDockerDaemonConfig(file, nil))

	assert.Equal(t, map[string]any{
		"splunk-token":   redactedValue,
		"splunk-url":     "https://splunk.example.com:8088",
		"syslog-tls-key": "/etc/docker/syslog-key.pem",
		"max-size":       "10m",
	}, cfg["log-opts"])
	assert.Equal(t, map[string]any{
		"http-proxy":  "http://proxy-user:" + redactedValue + "@proxy.example.com:3128",
		"https-proxy": "proxy-user:" + redactedValue + "@proxy.example.com:3129",
		"no-proxy":    "*.test.example.com,.example.org",
	}, cfg["proxies"])
	assert.Equal(t, []any{"https://mirror-user:" + redactedValue + "@mirror.example.com", "https://mirror.gcr.io"}, cfg["registry-mirrors"])

	// everything else is reported as configured
	for _, key := range []string{"log-driver", "hosts", "insecure-registries", "default-ulimits", "tlskey", "icc"} {
		assert.Equal(t, file[key], cfg[key], key)
	}
	// the parsed file itself is not modified
	assert.Equal(t, placeholderToken, file["log-opts"].(map[string]any)["splunk-token"])
}

// Synthetic: the same options set through dockerd flags; no target showed this.
func TestRedactDockerSettingsFlags(t *testing.T) {
	flags := parseDockerdCommandLine("dockerd --log-driver splunk --log-opt splunk-token=from-flag " +
		"--log-opt splunk-url=https://splunk.example.com:8088 --http-proxy http://u:from-flag@proxy.example.com:3128 " +
		"--https-proxy u:from-flag@proxy.example.com:3129").settings

	cfg := redactDockerSettings(mergeDockerDaemonConfig(map[string]any{}, flags))

	assert.Equal(t, map[string]any{
		"splunk-token": redactedValue,
		"splunk-url":   "https://splunk.example.com:8088",
	}, cfg["log-opts"])
	assert.Equal(t, "http://u:"+redactedValue+"@proxy.example.com:3128", cfg["http-proxy"])
	assert.Equal(t, "u:"+redactedValue+"@proxy.example.com:3129", cfg["https-proxy"])
}

// Synthetic: a proxy without credentials is reported as written.
func TestRedactDockerSettingsProxyWithoutCredentials(t *testing.T) {
	for _, proxy := range []string{"", "proxy.example.com:3128", "http://proxy.example.com:3128"} {
		cfg := redactDockerSettings(map[string]any{"proxies": map[string]any{"http-proxy": proxy}})
		assert.Equal(t, map[string]any{"http-proxy": proxy}, cfg["proxies"])
	}
}

// Synthetic: every field that reports a setting reads the redacted ones.
func TestDockerDaemonReportsNoCredentials(t *testing.T) {
	d := newTestDockerDaemon(t, dockerDaemonTestRuntime(t, []string{"linux", "unix", "os"}, map[string]string{
		"/etc/docker/daemon.json": `{
			"log-opts": {"splunk-token": "hidden-value", "max-size": "10m"},
			"proxies": {"https-proxy": "u:hidden-value@proxy.example.com:3129"},
			"registry-mirrors": ["https://u:hidden-value@mirror.example.com"]
		}`,
	}))

	opts := d.GetLogOpts()
	require.NoError(t, opts.Error)
	assert.Equal(t, map[string]any{"splunk-token": redactedValue, "max-size": "10m"}, opts.Data)

	mirrors := d.GetRegistryMirrors()
	require.NoError(t, mirrors.Error)
	assert.Equal(t, []any{"https://u:" + redactedValue + "@mirror.example.com"}, mirrors.Data)

	cfg := d.GetConfiguration()
	require.NoError(t, cfg.Error)
	assert.NotContains(t, fmt.Sprint(cfg.Data), "hidden-value")
}
