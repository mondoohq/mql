// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package kernel

import (
	"path"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type sysctlFile struct {
	path    string
	content string
}

func parseSysctlFiles(t *testing.T, files ...sysctlFile) *SysctlConfig {
	t.Helper()
	cfg := NewSysctlConfig()
	for _, f := range files {
		require.NoError(t, cfg.Parse(strings.NewReader(f.content), f.path))
	}
	return cfg
}

// effectiveValue returns the value that takes effect for name, and false
// when no assignment does.
func effectiveValue(cfg *SysctlConfig, name string) (string, bool) {
	settings, i := cfg.Lookup(name)
	if i < 0 {
		return "", false
	}
	return settings[i].Value, true
}

func TestNormalizeSysctlName(t *testing.T) {
	for in, want := range map[string]string{
		"fs.protected_hardlinks":              "fs.protected_hardlinks",
		"fs/protected_hardlinks":              "fs.protected_hardlinks",
		"/fs/protected_hardlinks":             "fs.protected_hardlinks",
		"  kernel.domainname ":                "kernel.domainname",
		"net.ipv4.conf.enp3s0/200.forwarding": "net.ipv4.conf.enp3s0/200.forwarding",
		"net/ipv4/conf/enp3s0.200/forwarding": "net.ipv4.conf.enp3s0/200.forwarding",
		"key.middle/part/with/dots.foo":       "key.middle/part/with/dots.foo",
		"key/middle.part.with.dots/foo":       "key.middle/part/with/dots.foo",
		"vm":                                  "vm",
		"net/ipv4/conf/*/rp_filter":           "net.ipv4.conf.*.rp_filter",
	} {
		assert.Equal(t, want, NormalizeSysctlName(in), in)
	}
}

func TestNormalizeSysctlValue(t *testing.T) {
	assert.Equal(t, "32768 60999", NormalizeSysctlValue("32768\t60999"))
	assert.Equal(t, "32768 60999", NormalizeSysctlValue("  32768   60999 "))
	assert.Equal(t, "", NormalizeSysctlValue(" "))
}

func TestSysctlConfigParse(t *testing.T) {
	cfg := parseSysctlFiles(t, sysctlFile{"/etc/sysctl.d/10-test.conf", `
# comment
; also a comment
fs.protected_hardlinks = 1
kernel/yama/ptrace_scope=2
-net.ipv4.conf.all.rp_filter = 0
-net.ipv4.conf.lo.rp_filter
not an assignment
kernel.domainname = a=b
net.ipv4.ip_local_port_range = 32768	60999
 = orphan value
`})

	require.Len(t, cfg.Assignments, 5)
	assert.Equal(t, SysctlAssignment{
		Key: "fs.protected_hardlinks", Name: "fs.protected_hardlinks", Value: "1",
		File: "/etc/sysctl.d/10-test.conf", Line: 4,
	}, cfg.Assignments[0])
	assert.Equal(t, "kernel/yama/ptrace_scope", cfg.Assignments[1].Key)
	assert.Equal(t, "kernel.yama.ptrace_scope", cfg.Assignments[1].Name)
	assert.Equal(t, 5, cfg.Assignments[1].Line)

	// A leading "-" on an assignment ignores errors, the key is the same.
	assert.Equal(t, "net.ipv4.conf.all.rp_filter", cfg.Assignments[2].Name)
	assert.True(t, cfg.Assignments[2].IgnoreErrors)

	// "-key" with no value excludes from globs and is not an assignment.
	assert.True(t, cfg.Exclusions["net.ipv4.conf.lo.rp_filter"])

	// A value is split at the first "=" only.
	assert.Equal(t, "a=b", cfg.Assignments[3].Value)
	assert.Equal(t, "32768 60999", cfg.Assignments[4].Value)
}

// The last assignment of a key takes effect, and every earlier one is still
// reported. The PR this resource replaces accepted any of them.
func TestSysctlConfigLastWins(t *testing.T) {
	cfg := parseSysctlFiles(t,
		sysctlFile{"/etc/sysctl.d/10-hardening.conf", "fs.protected_hardlinks = 1\n"},
		sysctlFile{"/etc/sysctl.d/99-local.conf", "fs/protected_hardlinks = 0\n"},
	)

	settings, i := cfg.Lookup("fs.protected_hardlinks")
	require.Len(t, settings, 2)
	assert.Equal(t, 1, i)
	assert.Equal(t, "0", settings[i].Value)
	assert.Equal(t, "/etc/sysctl.d/99-local.conf", settings[i].File)
}

func TestSysctlConfigUnset(t *testing.T) {
	cfg := parseSysctlFiles(t, sysctlFile{"/etc/sysctl.conf", "fs.suid_dumpable = 0\n"})
	settings, i := cfg.Lookup("fs.protected_hardlinks")
	assert.Empty(t, settings)
	assert.Equal(t, -1, i)
}

// Measured on Debian 12 with systemd-sysctl 252 and procps-ng 4.0.2: an
// explicit key is excluded from a glob even when the glob comes later.
func TestSysctlConfigExplicitBeatsLaterGlob(t *testing.T) {
	cfg := parseSysctlFiles(t,
		sysctlFile{"/etc/sysctl.d/10-explicit.conf", "net.ipv4.conf.lo.rp_filter = 0\n"},
		sysctlFile{"/etc/sysctl.d/20-glob.conf", "net.ipv4.conf.*.rp_filter = 2\n"},
	)

	v, ok := effectiveValue(cfg, "net.ipv4.conf.lo.rp_filter")
	assert.True(t, ok)
	assert.Equal(t, "0", v)

	// The glob is still listed for lo, it just doesn't take effect.
	settings, i := cfg.Lookup("net.ipv4.conf.lo.rp_filter")
	require.Len(t, settings, 2)
	assert.Equal(t, 0, i)

	v, ok = effectiveValue(cfg, "net.ipv4.conf.eth0.rp_filter")
	assert.True(t, ok)
	assert.Equal(t, "2", v)
}

// RHEL 9 ships this shape in /usr/lib/sysctl.d/50-redhat.conf: set every
// interface, exclude "all".
func TestSysctlConfigGlobExclusion(t *testing.T) {
	cfg := parseSysctlFiles(t, sysctlFile{"/usr/lib/sysctl.d/50-redhat.conf", `
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.*.rp_filter = 1
-net.ipv4.conf.all.rp_filter
`})

	settings, i := cfg.Lookup("net.ipv4.conf.all.rp_filter")
	require.Len(t, settings, 1)
	assert.Equal(t, -1, i)

	v, ok := effectiveValue(cfg, "net.ipv4.conf.eth0.rp_filter")
	assert.True(t, ok)
	assert.Equal(t, "1", v)

	// default is set explicitly, the glob matches it too
	settings, i = cfg.Lookup("net.ipv4.conf.default.rp_filter")
	require.Len(t, settings, 2)
	assert.Equal(t, 0, i)
}

func TestSysctlConfigLastGlobWins(t *testing.T) {
	cfg := parseSysctlFiles(t,
		sysctlFile{"/etc/sysctl.d/10-a.conf", "net.ipv4.conf.*.rp_filter = 1\n"},
		sysctlFile{"/etc/sysctl.d/20-b.conf", "net.ipv4.conf.e*.rp_filter = 2\n"},
	)
	v, _ := effectiveValue(cfg, "net.ipv4.conf.eth0.rp_filter")
	assert.Equal(t, "2", v)
	v, _ = effectiveValue(cfg, "net.ipv4.conf.lo.rp_filter")
	assert.Equal(t, "1", v)
}

// A wildcard stays within one /proc/sys path component.
func TestSysctlConfigGlobComponent(t *testing.T) {
	assert.True(t, MatchSysctlGlob("net.ipv4.conf.*.rp_filter", "net.ipv4.conf.eth0.rp_filter"))
	// VLAN interface enp3s0.200 is the component "enp3s0/200" in dotted form
	assert.True(t, MatchSysctlGlob("net.ipv4.conf.*.rp_filter", "net.ipv4.conf.enp3s0/200.rp_filter"))
	assert.False(t, MatchSysctlGlob("net.*.rp_filter", "net.ipv4.conf.eth0.rp_filter"))
	assert.True(t, MatchSysctlGlob("net/ipv4/conf/*/rp_filter", "net.ipv4.conf.lo.rp_filter"))
	assert.True(t, MatchSysctlGlob("net.ipv4.conf.eth[!1].rp_filter", "net.ipv4.conf.eth0.rp_filter"))
	assert.False(t, MatchSysctlGlob("net.ipv4.conf.eth[!1].rp_filter", "net.ipv4.conf.eth1.rp_filter"))
}

// A glob that matched no live parameter is listed under its pattern, and only
// the assignments of exactly that pattern apply to it.
func TestSysctlConfigPatternLookup(t *testing.T) {
	cfg := parseSysctlFiles(t, sysctlFile{"/etc/sysctl.d/10-a.conf", `
net.ipv4.conf.*.rp_filter = 1
net.ipv4.conf.e*.rp_filter = 2
net.ipv4.conf.*.rp_filter = 3
`})
	settings, i := cfg.Lookup("net.ipv4.conf.*.rp_filter")
	require.Len(t, settings, 2)
	assert.Equal(t, "3", settings[i].Value)

	assert.Equal(t, []string{"net.ipv4.conf.*.rp_filter", "net.ipv4.conf.e*.rp_filter"}, cfg.Names())
}

// The configuration file from the RHEL 7 and RHEL 8 reproductions, after an
// explicit kernel.kptr_restrict = 1 in an earlier file.
var legacySysctlFiles = []sysctlFile{
	{"/etc/sysctl.d/90-g01.conf", "kernel.kptr_restrict = 1\n"},
	{"/etc/sysctl.d/91-g01dash.conf", `-kernel.kptr_restrict = 2
net.ipv4.conf.*.log_martians = 1
-net.ipv4.conf.lo.log_martians
`},
}

func parseSysctlFilesWith(t *testing.T, features SysctlFeatures, files ...sysctlFile) *SysctlConfig {
	t.Helper()
	cfg := NewSysctlConfig()
	cfg.Features = features
	for _, f := range files {
		require.NoError(t, cfg.Parse(strings.NewReader(f.content), f.path))
	}
	return cfg
}

// systemd 219 (RHEL 7) knows neither a "-" prefix nor globs. It wrote "2" to
// /proc/sys/-kernel/kptr_restrict and "1" to the literal path
// net/ipv4/conf/*/log_martians, both failed, and the live values stayed 1
// and 0.
func TestSysctlConfigSystemd219(t *testing.T) {
	cfg := parseSysctlFilesWith(t, SysctlFeatures{}, legacySysctlFiles...)

	v, ok := effectiveValue(cfg, "kernel.kptr_restrict")
	assert.True(t, ok)
	assert.Equal(t, "1", v)

	_, ok = effectiveValue(cfg, "net.ipv4.conf.eth0.log_martians")
	assert.False(t, ok)

	// The dashed key is a parameter of its own, which no kernel has.
	settings, i := cfg.Lookup("-kernel.kptr_restrict")
	require.Equal(t, 0, i)
	assert.Equal(t, "-kernel.kptr_restrict", settings[0].Key)
	assert.False(t, settings[0].IgnoreErrors)

	// The glob is a literal name too, listed on its own, and the exclusion
	// line is not an assignment.
	assert.False(t, cfg.IsGlob("net.ipv4.conf.*.log_martians"))
	v, ok = effectiveValue(cfg, "net.ipv4.conf.*.log_martians")
	assert.True(t, ok)
	assert.Equal(t, "1", v)
	assert.Empty(t, cfg.Exclusions)
}

// systemd 239 on RHEL 8 has the "-" prefix backported, not globs: it set
// kernel.kptr_restrict to 2 and logged "Couldn't write '1' to
// 'net/ipv4/conf/*/log_martians', ignoring".
func TestSysctlConfigSystemdDashWithoutGlobs(t *testing.T) {
	cfg := parseSysctlFilesWith(t, SysctlFeatures{IgnoreErrorsPrefix: true}, legacySysctlFiles...)

	v, ok := effectiveValue(cfg, "kernel.kptr_restrict")
	assert.True(t, ok)
	assert.Equal(t, "2", v)
	settings, i := cfg.Lookup("kernel.kptr_restrict")
	assert.True(t, settings[i].IgnoreErrors)

	_, ok = effectiveValue(cfg, "net.ipv4.conf.eth0.log_martians")
	assert.False(t, ok)
	assert.Empty(t, cfg.Exclusions)
}

func TestSysctlConfigSystemdModern(t *testing.T) {
	cfg := parseSysctlFiles(t, legacySysctlFiles...)

	v, _ := effectiveValue(cfg, "kernel.kptr_restrict")
	assert.Equal(t, "2", v)
	v, ok := effectiveValue(cfg, "net.ipv4.conf.eth0.log_martians")
	assert.True(t, ok)
	assert.Equal(t, "1", v)
	_, ok = effectiveValue(cfg, "net.ipv4.conf.lo.log_martians")
	assert.False(t, ok)
}

func TestParseSystemdSysctlFeatures(t *testing.T) {
	none := SysctlFeatures{}
	dash := SysctlFeatures{IgnoreErrorsPrefix: true}
	all := SysctlFeatures{IgnoreErrorsPrefix: true, Globs: true}
	for out, want := range map[string]SysctlFeatures{
		// RHEL 7
		"systemd 219\n+PAM +AUDIT +SELINUX +IMA -APPARMOR +SMACK +SYSVINIT\n": none,
		// Debian 9, Ubuntu 18.04, Debian 10
		"systemd 232\n+PAM +AUDIT\n":          none,
		"systemd 237\n+PAM +AUDIT +SELINUX\n": none,
		"systemd 241 (241)\n+PAM +AUDIT\n":    none,
		"systemd 242\n":                       none,
		// RHEL 8 before and after the backport of the "-" prefix
		"systemd 239 (239-51.el8_5.2)\n+PAM\n":    none,
		"systemd 239 (239-57.el8)\n+PAM\n":        dash,
		"systemd 239 (239-82.el8_10.17)\n+PAM\n":  dash,
		"systemd 243\n":                           dash,
		"systemd 244 (244.1-1)\n":                 dash,
		"systemd 245 (245.4-4ubuntu3.24)\n+PAM\n": all,
		"systemd 252 (252-51.el9_6.1)\n":          all,
		"systemd 258 (258.2-1.fc44)\n":            all,
	} {
		got, ok := ParseSystemdSysctlFeatures(out)
		assert.True(t, ok, out)
		assert.Equal(t, want, got, out)
	}

	for _, out := range []string{"", "bash: systemd-sysctl: command not found\n", "systemd\n"} {
		_, ok := ParseSystemdSysctlFeatures(out)
		assert.False(t, ok, out)
	}
}

// Measured: kernel-default 6.4.0-150600.23.103.1.x86_64 (the SLE 15 SP6
// kernel) on openSUSE Leap 15.6, /boot/sysctl.conf-6.4.0-150600.23.103-default,
// 2026-12-04. The aarch64 build of it and kernel-default 6.12.0-160000.41.1 on
// Leap 16.0 (aarch64) ship the same file without the vm.dirty_ratio line.
const suseKernelSysctlConf = `# Generated file - do not edit.
# Disable the hung task timer by default. (bnc#552820)
kernel.hung_task_timeout_secs = 0

# Increase defaults for IPC (bnc#146656)
kernel.msgmax = 65536
kernel.msgmnb = 65536
# Increase defaults for IPC (bnc#146656) (64-bit, 4k pages)
kernel.shmmax = 0xffffffffffffffff
# SHMALL = SHMMAX/PAGE_SIZE*(SHMMNI/16)
kernel.shmall = 0x0fffffffffffff00
# The desktop workload is sensitive to latency, so start writeout earlier
# (bnc#552883)
vm.dirty_ratio=20
`

// Measured: suse-module-tools 15.6.14-150600.3.17.1 on openSUSE Leap 15.6 and
// 16.0.65-160000.1.1 on Leap 16.0, 2026-12-04.
const (
	suseBootSysctlService = `[Unit]
Description=Apply Kernel Variables for %v from /boot
DefaultDependencies=no
Conflicts=shutdown.target
Before=systemd-sysctl.service
After=systemd-modules-load.service
ConditionPathExists=!/usr/lib/modules/%v/sysctl.conf
ConditionPathExists=/boot/sysctl.conf-%v
RequiresMountsFor=/boot

[Service]
Type=oneshot
ExecStart=/usr/lib/systemd/systemd-sysctl /boot/sysctl.conf-%v
RemainAfterExit=yes
`
	suseKernelSysctlService = `[Unit]
Description=Apply Kernel Variables for %v
DefaultDependencies=no
Conflicts=shutdown.target
Before=systemd-sysctl.service
After=systemd-modules-load.service
ConditionPathExists=/usr/lib/modules/%v/sysctl.conf
RequiresMountsFor=/boot

[Service]
Type=oneshot
ExecStart=/usr/lib/systemd/systemd-sysctl /usr/lib/modules/%v/sysctl.conf
RemainAfterExit=yes
`
	suse15DropIn = "[Unit]\nWants=boot-sysctl.service\n"
	suse16DropIn = "[Unit]\nWants=kernel-sysctl.service\nWants=boot-sysctl.service\n"
	// From the sles12-sp5 branch of github.com/openSUSE/suse-module-tools
	// (version 12.13). No SLES 12 host was measured.
	suse12DropIn = `[Unit]
RequiresMountsFor=/boot

[Service]
ExecStartPre=-/usr/lib/systemd/systemd-sysctl /boot/sysctl.conf-%v
`
)

func memFS(t *testing.T, files map[string]string) afero.Fs {
	t.Helper()
	fs := afero.NewMemMapFs()
	for p, content := range files {
		require.NoError(t, fs.MkdirAll(path.Dir(p), 0o755))
		require.NoError(t, afero.WriteFile(fs, p, []byte(content), 0o644))
	}
	return fs
}

func TestSuseKernelSysctlFile(t *testing.T) {
	const (
		dropIn        = "/usr/lib/systemd/system/systemd-sysctl.service.d/50-kernel-uname_r.conf"
		bootUnit      = "/usr/lib/systemd/system/boot-sysctl.service"
		kernelUnit    = "/usr/lib/systemd/system/kernel-sysctl.service"
		sles12Release = "4.12.14-122.37-default"
		sles15Release = "6.4.0-150600.23.103-default"
		sles16Release = "6.12.0-160000.41-default"
	)

	tests := []struct {
		name    string
		files   map[string]string
		release string
		want    string
	}{
		{
			// Synthetic: SLES 12 layout from the suse-module-tools sources.
			name: "SLES 12 drop-in reads /boot",
			files: map[string]string{
				dropIn:                               suse12DropIn,
				"/boot/sysctl.conf-" + sles12Release: suseKernelSysctlConf,
			},
			release: sles12Release,
			want:    "/boot/sysctl.conf-" + sles12Release,
		},
		{
			// Measured: Leap 15.6 with kernel-default installed.
			name: "SLES 15 boot-sysctl.service reads /boot",
			files: map[string]string{
				dropIn:                               suse15DropIn,
				bootUnit:                             suseBootSysctlService,
				"/boot/sysctl.conf-" + sles15Release: suseKernelSysctlConf,
			},
			release: sles15Release,
			want:    "/boot/sysctl.conf-" + sles15Release,
		},
		{
			// Measured: Leap 16.0 with kernel-default installed. /boot holds
			// a link to the modules file there; boot-sysctl.service skips it.
			name: "SLES 16 kernel-sysctl.service reads /usr/lib/modules",
			files: map[string]string{
				dropIn:                               suse16DropIn,
				bootUnit:                             suseBootSysctlService,
				kernelUnit:                           suseKernelSysctlService,
				"/boot/sysctl.conf-" + sles16Release: suseKernelSysctlConf,
				"/usr/lib/modules/" + sles16Release + "/sysctl.conf": suseKernelSysctlConf,
			},
			release: sles16Release,
			want:    "/usr/lib/modules/" + sles16Release + "/sysctl.conf",
		},
		{
			// Synthetic: a SLES 16 kernel on SLES 15, where no unit reads the
			// modules file and boot-sysctl.service skips itself because it
			// exists; no target showed this.
			name: "SLES 15 boot-sysctl.service skips when the modules file exists",
			files: map[string]string{
				bootUnit:                             suseBootSysctlService,
				"/boot/sysctl.conf-" + sles15Release: suseKernelSysctlConf,
				"/usr/lib/modules/" + sles15Release + "/sysctl.conf": suseKernelSysctlConf,
			},
			release: sles15Release,
			want:    "",
		},
		{
			// Synthetic: kernel-sysctl.service installed, kernel ships only the
			// /boot file; no target showed this.
			name: "kernel-sysctl.service without a modules file falls back to /boot",
			files: map[string]string{
				bootUnit:                             suseBootSysctlService,
				kernelUnit:                           suseKernelSysctlService,
				"/boot/sysctl.conf-" + sles15Release: suseKernelSysctlConf,
			},
			release: sles15Release,
			want:    "/boot/sysctl.conf-" + sles15Release,
		},
		{
			// Synthetic: no suse-module-tools unit applies the file.
			name: "no unit",
			files: map[string]string{
				"/boot/sysctl.conf-" + sles15Release: suseKernelSysctlConf,
			},
			release: sles15Release,
			want:    "",
		},
		{
			// Synthetic: the running kernel has no file, another kernel does.
			name: "other kernel's file",
			files: map[string]string{
				bootUnit:                             suseBootSysctlService,
				"/boot/sysctl.conf-" + sles15Release: suseKernelSysctlConf,
			},
			release: "6.4.0-150600.23.92-default",
			want:    "",
		},
		{
			// Synthetic: no running kernel release.
			name: "no release",
			files: map[string]string{
				bootUnit:                             suseBootSysctlService,
				"/boot/sysctl.conf-" + sles15Release: suseKernelSysctlConf,
			},
			release: "",
			want:    "",
		},
		{
			// Synthetic: a release that would leave /usr/lib/modules.
			name: "release with a path separator",
			files: map[string]string{
				kernelUnit:                     suseKernelSysctlService,
				"/usr/lib/sysctl.conf":         suseKernelSysctlConf,
				"/usr/lib/modules/sysctl.conf": suseKernelSysctlConf,
			},
			release: "..",
			want:    "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, SuseKernelSysctlFile(memFS(t, tc.files), tc.release))
		})
	}
}

func TestSuseKernelSysctlReleases(t *testing.T) {
	// Measured: Leap 16.0 with kernel-default installed has the file under
	// /boot and /usr/lib/modules for one release.
	fs := memFS(t, map[string]string{
		"/boot/sysctl.conf-6.12.0-160000.41-default":            suseKernelSysctlConf,
		"/usr/lib/modules/6.12.0-160000.41-default/sysctl.conf": suseKernelSysctlConf,
		"/usr/lib/modules/6.12.0-160000.41-default/modules.dep": "",
		"/boot/vmlinuz-6.12.0-160000.41-default":                "",
		"/boot/System.map-6.12.0-160000.41-default":             "",
	})
	assert.Equal(t, []string{"6.12.0-160000.41-default"}, SuseKernelSysctlReleases(fs))

	// Synthetic: two installed kernels, and a modules directory without a
	// sysctl file.
	fs = memFS(t, map[string]string{
		"/boot/sysctl.conf-6.4.0-150600.23.92-default":             suseKernelSysctlConf,
		"/boot/sysctl.conf-6.4.0-150600.23.103-default":            suseKernelSysctlConf,
		"/usr/lib/modules/6.4.0-150600.23.103-default/modules.dep": "",
	})
	assert.Equal(t, []string{"6.4.0-150600.23.103-default", "6.4.0-150600.23.92-default"}, SuseKernelSysctlReleases(fs))

	// Synthetic: an image without a kernel.
	assert.Empty(t, SuseKernelSysctlReleases(memFS(t, map[string]string{"/etc/os-release": ""})))
}

// alpineSysctlFS is the sysctl configuration of the Alpine 3.21 and 3.24
// audit hosts.
func alpineSysctlFS(t *testing.T) afero.Fs {
	t.Helper()
	fs := afero.NewMemMapFs()
	// Measured: Alpine 3.21 (BusyBox sysctl) and 3.24 (procps-ng sysctl), 2026-12-05
	for p, content := range map[string]string{
		"/usr/lib/sysctl.d/00-alpine.conf":    "net.ipv4.conf.default.rp_filter = 1\nnet.ipv4.conf.all.rp_filter = 1\nkernel.panic = 120\n",
		"/usr/lib/sysctl.d/99-g01.conf":       "vm.dirty_ratio = 30\n",
		"/usr/local/lib/sysctl.d/50-g01.conf": "vm.swappiness = 13\n",
		"/etc/sysctl.d/10-g01.conf":           "vm.dirty_ratio = 25\nkernel.kptr_restrict = 1\n",
		"/etc/sysctl.d/30-g01glob.conf":       "-net.ipv4.g01_does_not_exist = 1\nnet.ipv4.conf.*.rp_filter = 2\nvm.dirty_background_ratio = 7\n",
		"/etc/sysctl.d/README":                "Files in this directory ending in .conf are applied\n",
		"/etc/sysctl.conf":                    "kernel.dmesg_restrict = 0\n",
		"/run/sysctl.d/50-g01.conf":           "kernel.dmesg_restrict = 1\n",
	} {
		require.NoError(t, afero.WriteFile(fs, p, []byte(content), 0o644))
	}
	require.NoError(t, fs.MkdirAll("/lib/sysctl.d", 0o755))
	return fs
}

func parseFilesFrom(t *testing.T, fs afero.Fs, features SysctlFeatures, files []string) *SysctlConfig {
	t.Helper()
	cfg := NewSysctlConfig()
	cfg.Features = features
	for _, p := range files {
		data, err := afero.ReadFile(fs, p)
		require.NoError(t, err)
		require.NoError(t, cfg.Parse(strings.NewReader(string(data)), p))
	}
	return cfg
}

func TestOpenRCSysctlFiles(t *testing.T) {
	fs := alpineSysctlFS(t)
	files, err := OpenRCSysctlFiles(fs)
	require.NoError(t, err)
	// /usr/local/lib/sysctl.d and README are not read; /run/sysctl.d is last
	assert.Equal(t, []string{
		"/usr/lib/sysctl.d/00-alpine.conf",
		"/usr/lib/sysctl.d/99-g01.conf",
		"/etc/sysctl.d/10-g01.conf",
		"/etc/sysctl.d/30-g01glob.conf",
		"/etc/sysctl.conf",
		"/run/sysctl.d/50-g01.conf",
	}, files)

	// Measured: the values `rc-service sysctl restart` left in /proc/sys on
	// both hosts.
	cfg := parseFilesFrom(t, fs, ModernSysctlFeatures, files)
	v, ok := effectiveValue(cfg, "vm.dirty_ratio")
	assert.True(t, ok)
	assert.Equal(t, "25", v)
	v, ok = effectiveValue(cfg, "kernel.dmesg_restrict")
	assert.True(t, ok)
	assert.Equal(t, "1", v)
	_, ok = effectiveValue(cfg, "vm.swappiness")
	assert.False(t, ok, "/usr/local/lib/sysctl.d is not applied")
}

func TestOpenRCSysctlFilesShadowing(t *testing.T) {
	// Synthetic: same names across directories, and /lib/sysctl.d on a
	// split-/usr host; no target showed this.
	fs := afero.NewMemMapFs()
	for _, p := range []string{
		"/lib/sysctl.d/10-a.conf",
		"/usr/lib/sysctl.d/10-a.conf",
		"/usr/lib/sysctl.d/20-etc.conf",
		"/usr/lib/sysctl.d/30-run.conf",
		"/usr/lib/sysctl.d/.hidden.conf",
		"/etc/sysctl.d/20-etc.conf",
		"/etc/sysctl.d/40-run.conf",
		"/run/sysctl.d/30-run.conf",
		"/run/sysctl.d/40-run.conf",
	} {
		require.NoError(t, afero.WriteFile(fs, p, []byte("vm.swappiness = 1\n"), 0o644))
	}
	require.NoError(t, fs.MkdirAll("/etc/sysctl.d/50-dir.conf", 0o755))
	files, err := OpenRCSysctlFiles(fs)
	require.NoError(t, err)
	assert.Equal(t, []string{
		"/lib/sysctl.d/10-a.conf",
		"/usr/lib/sysctl.d/10-a.conf",
		"/etc/sysctl.d/20-etc.conf",
		"/run/sysctl.d/30-run.conf",
		"/run/sysctl.d/40-run.conf",
	}, files)
}

func TestOpenRCSysctlScriptAppliesFiles(t *testing.T) {
	// Measured: /etc/init.d/sysctl, identical on Alpine 3.20 to 3.25 (OpenRC
	// 0.54 to 0.64.3), 2026-12-05
	script, err := afero.ReadFile(afero.NewOsFs(), "testdata/alpine_openrc_sysctl.initd")
	require.NoError(t, err)
	assert.True(t, OpenRCSysctlScriptAppliesFiles(string(script)))

	// Synthetic: upstream OpenRC's Linux_sysctl from init.d/sysctl.in; no
	// target showed this.
	upstream := "BSD_sysctl()\n{\n\tfor conf in /etc/sysctl.conf /etc/sysctl.d/*.conf; do\n\tdone\n}\n" +
		"Linux_sysctl()\n{\n\tsysctl ${quiet} --system\n}\n"
	assert.False(t, OpenRCSysctlScriptAppliesFiles(upstream))
	assert.False(t, OpenRCSysctlScriptAppliesFiles(""))
}

// BusyBox `sysctl -p` reads neither globs nor the "-" prefix; procps-ng
// expands the glob.
func TestSysctlBusyboxFeatures(t *testing.T) {
	fs := alpineSysctlFS(t)
	files := []string{"/usr/lib/sysctl.d/00-alpine.conf", "/etc/sysctl.d/30-g01glob.conf"}

	// Measured: Alpine 3.21, BusyBox sysctl rejected the glob ("unknown key")
	// and rp_filter stayed 1.
	cfg := parseFilesFrom(t, fs, BusyboxSysctlFeatures, files)
	_, ok := effectiveValue(cfg, "net.ipv4.conf.eth0.rp_filter")
	assert.False(t, ok)
	v, _ := effectiveValue(cfg, "net.ipv4.conf.all.rp_filter")
	assert.Equal(t, "1", v)
	_, ok = effectiveValue(cfg, "net.ipv4.g01_does_not_exist")
	assert.False(t, ok, "the dash is part of the key")

	// Measured: Alpine 3.24, procps-ng sysctl set eth0 and lo rp_filter to 2.
	cfg = parseFilesFrom(t, fs, ModernSysctlFeatures, files)
	v, _ = effectiveValue(cfg, "net.ipv4.conf.eth0.rp_filter")
	assert.Equal(t, "2", v)
}
