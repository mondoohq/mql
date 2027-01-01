// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/multierr"
	"go.mondoo.com/mql/utils/syncx"
)

func newAuditdRulesTestRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()

	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Name:    "oraclelinux",
			Version: "8",
			Family:  []string{"oraclelinux", "linux"},
		},
	})
	require.NoError(t, err)

	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

// newAuditdFilesTestRuntime serves files (path to content) and directories
// from a mock filesystem.
func newAuditdFilesTestRuntime(t *testing.T, files map[string]string, dirs ...string) *plugin.Runtime {
	t.Helper()

	data := &mock.TomlData{Files: map[string]*mock.MockFileData{}}
	for path, content := range files {
		data.Files[path] = &mock.MockFileData{Path: path, Content: content, StatData: mock.FileInfo{Mode: 0o640}}
	}
	for _, dir := range dirs {
		data.Files[dir] = &mock.MockFileData{Path: dir, StatData: mock.FileInfo{Mode: os.ModeDir | 0o750, IsDir: true}}
	}

	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "ubuntu", Family: []string{"debian", "linux"}},
	}, mock.WithData(data))
	require.NoError(t, err)

	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

func controlValues(t *testing.T, rules *mqlAuditdRules, flag string) []string {
	t.Helper()
	controls := rules.GetControls()
	require.NoError(t, controls.Error)
	res := []string{}
	for _, raw := range controls.Data {
		c := raw.(*mqlAuditdRuleControl)
		if c.Flag.Data == flag {
			res = append(res, c.Value.Data)
		}
	}
	return res
}

func TestAuditdRulesReadsRulesDirLikeAugenrules(t *testing.T) {
	runtime := newAuditdFilesTestRuntime(t, map[string]string{
		"/etc/audit/rules.d/10-b.rules":        "-b 10\n",
		"/etc/audit/rules.d/9-a.rules":         "-b 9\n",
		"/etc/audit/rules.d/.hidden.rules":     "-b 0\n",
		"/etc/audit/rules.d/README":            "-b 1\n",
		"/etc/audit/rules.d/nested/x.rules":    "-b 2\n",
		"/etc/audit/rules.d/old.rules/x.rules": "-b 3\n",
		"/etc/audit/audit.rules":               "-b 4\n",
	}, "/etc/audit/rules.d", "/etc/audit/rules.d/nested", "/etc/audit/rules.d/old.rules")
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	assert.Equal(t, "/etc/audit/rules.d", rules.GetPath().Data)
	assert.True(t, rules.GetExists().Data)
	// top-level *.rules only, in natural order: 9-a before 10-b
	assert.Equal(t, []string{"9", "10"}, controlValues(t, rules, "-b"))
}

func TestAuditdRulesConcatenatesRulesDirLikeAugenrules(t *testing.T) {
	// augenrules cats the files with no separator, so a file whose last line
	// has no newline runs into the next file's first line. auditctl then
	// rejects the merged line, and the kernel has neither watch.
	runtime := newAuditdFilesTestRuntime(t, map[string]string{
		"/etc/audit/rules.d/50-sweep.rules": "-w /etc/hosts -p wa -k hosts\n",
		"/etc/audit/rules.d/59-nonl.rules":  "-w /etc/sudoers -p wa -k sudoers",
		"/etc/audit/rules.d/60-next.rules":  "-w /etc/issue -p wa -k after60\n",
	}, "/etc/audit/rules.d")
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	paths := watchPaths(t, rules)
	assert.NotContains(t, paths, "watch:/etc/sudoers")
	assert.NotContains(t, paths, "watch:/etc/issue")
	assert.Contains(t, paths, "watch:/etc/hosts")
}

func TestAuditdRulesFallsBackToAuditRules(t *testing.T) {
	t.Run("rules.d missing", func(t *testing.T) {
		runtime := newAuditdFilesTestRuntime(t, map[string]string{
			"/etc/audit/audit.rules": "-w /etc/shadow -p wa -k identity\n",
		})
		rules := &mqlAuditdRules{MqlRuntime: runtime}

		assert.Equal(t, "/etc/audit/audit.rules", rules.GetPath().Data)
		assert.True(t, rules.GetExists().Data)
		files := rules.GetFiles()
		require.NoError(t, files.Error)
		require.Len(t, files.Data, 1)
		assert.Equal(t, "/etc/shadow", files.Data[0].(*mqlAuditdRuleFile).Path.Data)
	})

	t.Run("rules.d without rule files", func(t *testing.T) {
		runtime := newAuditdFilesTestRuntime(t, map[string]string{
			"/etc/audit/rules.d/README": "not a rule file\n",
			"/etc/audit/audit.rules":    "-b 8192\n",
		}, "/etc/audit/rules.d")
		rules := &mqlAuditdRules{MqlRuntime: runtime}

		assert.Equal(t, "/etc/audit/audit.rules", rules.GetPath().Data)
		assert.Equal(t, []string{"8192"}, controlValues(t, rules, "-b"))
	})
}

// Each host has a watch on /etc/passwd in audit.rules and one on /etc/shadow
// in rules.d. The audit service loads only one of them.
func TestAuditdRulesFollowsTheAuditService(t *testing.T) {
	const (
		// Measured: the lines of auditd.service in Debian 8 (audit 2.4) and
		// Ubuntu 16.04 (2.4.5), then in Debian 9 (2.6.7) to Ubuntu 22.04 (3.0.7)
		unitAuditctl   = "[Service]\nExecStart=/sbin/auditd -n\n#ExecStartPost=-/sbin/augenrules --load\nExecStartPost=-/sbin/auditctl -R /etc/audit/audit.rules\n"
		unitAugenrules = "[Service]\nExecStart=/sbin/auditd -n\nExecStartPost=-/sbin/augenrules --load\n#ExecStartPost=-/sbin/auditctl -R /etc/audit/audit.rules\n#ExecStopPost=/sbin/auditctl -R /etc/audit/audit-stop.rules\n"
		// Measured: from the init scripts of CentOS 6.10 and Debian 8
		initRedHat = "if test x\"$USE_AUGENRULES\" != \"x\" ; then\n  test -d /etc/audit/rules.d && /sbin/augenrules\nfi\ntest -f /etc/audit/audit.rules && /sbin/auditctl -R /etc/audit/audit.rules >/dev/null\n"
		initDebian = "case \"$USE_AUGENRULES\" in\n  no|NO) ;;\n  *) [ -d /etc/audit/rules.d ] && /sbin/augenrules >/dev/null ;;\nesac\n"

		unit = "/lib/systemd/system/auditd.service"
		file = "/etc/audit/audit.rules"
		dir  = "/etc/audit/rules.d"
	)
	for _, tc := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		// Measured: 2026-12-31, compared with auditctl -l on CentOS 6.10 and
		// Debian 8.11. Ubuntu 16.04 has the same unit lines; no host ran it.
		{"RHEL 6", map[string]string{"/etc/init.d/auditd": initRedHat, "/etc/sysconfig/auditd": "USE_AUGENRULES=\"no\"\n"}, file},
		{"Debian 8 and Ubuntu 16.04", map[string]string{unit: unitAuditctl, "/etc/init.d/auditd": initDebian, "/etc/default/auditd": "USE_AUGENRULES=\"no\"\n"}, file},
		{"Debian 9 and later", map[string]string{unit: unitAugenrules, "/etc/init.d/auditd": initDebian, "/etc/default/auditd": "USE_AUGENRULES=\"yes\"\n"}, dir},
		// Synthetic: settings an administrator can make; no target showed these.
		{"RHEL 6 with augenrules on", map[string]string{"/etc/init.d/auditd": initRedHat, "/etc/sysconfig/auditd": "USE_AUGENRULES=\"yes\"\n"}, dir},
		{"RHEL 6 without the setting", map[string]string{"/etc/init.d/auditd": initRedHat, "/etc/sysconfig/auditd": "#USE_AUGENRULES=\"yes\"\n"}, file},
		{"Debian init script without the setting", map[string]string{"/etc/init.d/auditd": initDebian, "/etc/default/auditd": "EXTRAOPTIONS=\"\"\n"}, dir},
		{"an init script older than augenrules", map[string]string{"/etc/init.d/auditd": "/sbin/auditctl -R /etc/audit/audit.rules\n"}, file},
		{"a unit copied to /etc", map[string]string{unit: unitAugenrules, "/etc/systemd/system/auditd.service": unitAuditctl}, file},
		{"a drop-in", map[string]string{unit: unitAuditctl, "/etc/systemd/system/auditd.service.d/rules.conf": "[Service]\nExecStartPost=\nExecStartPost=-/sbin/augenrules --load\n"}, dir},
		{"a unit that loads no rules", map[string]string{unit: "[Service]\nExecStart=/usr/sbin/auditd\n"}, dir},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mem := afero.NewMemMapFs()
			writeMemFSFile(t, mem, file, []byte("-w /etc/passwd -p wa -k identity\n"))
			writeMemFSFile(t, mem, dir+"/audit.rules", []byte("-w /etc/shadow -p wa -k identity\n"))
			for p, content := range tc.files {
				writeMemFSFile(t, mem, p, []byte(content))
			}
			rules := &mqlAuditdRules{MqlRuntime: memFSRuntime(t, mem)}

			path := rules.GetPath()
			require.NoError(t, path.Error)
			assert.Equal(t, tc.want, path.Data)

			want := "watch:/etc/shadow"
			if tc.want == file {
				want = "watch:/etc/passwd"
			}
			assert.Equal(t, []string{want}, watchPaths(t, rules))
		})
	}
}

func TestAuditdRulesMissingPathReturnsEmptyLists(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	exists := rules.GetExists()
	require.NoError(t, exists.Error)
	assert.False(t, exists.Data)

	watches := rules.GetWatches()
	require.NoError(t, watches.Error)
	assert.Empty(t, watches.Data)

	immutable := rules.GetImmutable()
	require.NoError(t, immutable.Error)
	assert.False(t, immutable.Data)

	controls := rules.GetControls()
	require.NoError(t, controls.Error)
	assert.Empty(t, controls.Data)
	assert.Equal(t, plugin.StateIsSet, controls.State)

	files := rules.GetFiles()
	require.NoError(t, files.Error)
	assert.Empty(t, files.Data)
	assert.Equal(t, plugin.StateIsSet, files.State)

	syscalls := rules.GetSyscalls()
	require.NoError(t, syscalls.Error)
	assert.Empty(t, syscalls.Data)
	assert.Equal(t, plugin.StateIsSet, syscalls.State)
}

func TestAuditdSyscallRuleParsing(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	content := `
# 64-bit DAC permission modification rule
-a always,exit -F arch=b64 -S chmod,fchmod,chown -F auid>=1000 -F auid!=unset -k perm_mod
# 32-bit variant using the raw unset sentinel
-a always,exit -F arch=b32 -S chmod -F auid>=1000 -F auid!=4294967295 -k perm_mod
# rule without any arch or auid filters
-a always,exit -S execve -k exec
`

	var errs multierr.Errors
	rules.parse(content, &errs)
	require.NoError(t, errs.Deduplicate())
	require.Len(t, rules.Syscalls.Data, 3)

	t.Run("b64 rule derives arch, auidMin and excludesUnsetAuid", func(t *testing.T) {
		r := rules.Syscalls.Data[0].(*mqlAuditdRuleSyscall)
		assert.Equal(t, "b64", r.Arch.Data)
		assert.Equal(t, []any{"chmod", "fchmod", "chown"}, r.Syscalls.Data)
		assert.Equal(t, int64(1000), r.AuidMin.Data)
		assert.Equal(t, plugin.StateIsSet, r.AuidMin.State)
		assert.True(t, r.ExcludesUnsetAuid.Data)
		assert.Equal(t, "perm_mod", r.Keyname.Data)
	})

	t.Run("b32 rule treats the 4294967295 sentinel as unset", func(t *testing.T) {
		r := rules.Syscalls.Data[1].(*mqlAuditdRuleSyscall)
		assert.Equal(t, "b32", r.Arch.Data)
		assert.Equal(t, int64(1000), r.AuidMin.Data)
		assert.True(t, r.ExcludesUnsetAuid.Data)
	})

	t.Run("rule without arch/auid filters leaves fields empty and auidMin null", func(t *testing.T) {
		r := rules.Syscalls.Data[2].(*mqlAuditdRuleSyscall)
		assert.Equal(t, "", r.Arch.Data)
		assert.False(t, r.ExcludesUnsetAuid.Data)
		assert.NotEqual(t, 0, r.AuidMin.State&plugin.StateIsNull)
	})
}

func TestAuditdSyscallAuidGreaterThan(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	// `auid>999` is the strict-greater-than spelling of `auid>=1000`; auidMin
	// reports the effective lower bound of 1000 either way.
	content := "-a always,exit -F arch=b64 -S execve -F auid>999 -k t\n"

	var errs multierr.Errors
	rules.parse(content, &errs)
	require.NoError(t, errs.Deduplicate())
	require.Len(t, rules.Syscalls.Data, 1)

	r := rules.Syscalls.Data[0].(*mqlAuditdRuleSyscall)
	assert.Equal(t, int64(1000), r.AuidMin.Data)
}

func TestAuditdSyscallRuleRepeatedFlags(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	// Syscalls may be supplied via repeated -S flags as well as comma lists;
	// both forms must accumulate into a single flat syscalls list.
	content := "-a always,exit -F arch=b64 -S open -S openat,creat -k access\n"

	var errs multierr.Errors
	rules.parse(content, &errs)
	require.NoError(t, errs.Deduplicate())
	require.Len(t, rules.Syscalls.Data, 1)

	r := rules.Syscalls.Data[0].(*mqlAuditdRuleSyscall)
	assert.Equal(t, []any{"open", "openat", "creat"}, r.Syscalls.Data)
}

func TestNormalizeAuditdConfigFields(t *testing.T) {
	t.Run("lowercases keys and downcases enum values", func(t *testing.T) {
		res, err := normalizeAuditdConfigFields(map[string]any{
			"Log_Format": "ENABLED",
			"Log_File":   "/var/log/audit/audit.log",
		})
		require.NoError(t, err)
		assert.Equal(t, "enabled", res["log_format"])
		// log_file is not a downcase keyword, so its value is preserved verbatim.
		assert.Equal(t, "/var/log/audit/audit.log", res["log_file"])
	})

	t.Run("reports the offending field name for non-string values", func(t *testing.T) {
		_, err := normalizeAuditdConfigFields(map[string]any{
			"broken": map[string]any{"nested": "value"},
		})
		require.Error(t, err)
		// The error must name the field that failed (`broken`), not an empty string.
		assert.Contains(t, err.Error(), "broken")
	})
}

func TestAuditdSyscallRuleMalformedAction(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	// A malformed `-a` rule carries no comma (the list segment is missing).
	// Parsing must not panic; the action is captured and the list is empty.
	content := "-a always -S execve -k t\n"

	var errs multierr.Errors
	require.NotPanics(t, func() {
		rules.parse(content, &errs)
	})
	require.NoError(t, errs.Deduplicate())
	require.Len(t, rules.Syscalls.Data, 1)

	r := rules.Syscalls.Data[0].(*mqlAuditdRuleSyscall)
	assert.Equal(t, "always", r.Action.Data)
	assert.Equal(t, "", r.List.Data)
}

func TestAuditdControlRuleParsing(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	content := `
# comment line, must be skipped

-D
-b 8192
-f 1
--backlog_wait_time 60000
`

	var errs multierr.Errors
	rules.parse(content, &errs)
	require.NoError(t, errs.Deduplicate())
	require.Len(t, rules.Controls.Data, 4)
	assert.Empty(t, rules.Syscalls.Data)
	assert.Empty(t, rules.Files.Data)

	got := map[string]string{}
	for _, raw := range rules.Controls.Data {
		c := raw.(*mqlAuditdRuleControl)
		got[c.Flag.Data] = c.Value.Data
	}
	assert.Equal(t, map[string]string{
		"-D":                  "",
		"-b":                  "8192",
		"-f":                  "1",
		"--backlog_wait_time": "60000",
	}, got)
}

func TestAuditdFileRuleParsing(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	content := `
-w /etc/shadow -p wa -k identity
-w /etc/passwd
`

	var errs multierr.Errors
	rules.parse(content, &errs)
	require.NoError(t, errs.Deduplicate())
	require.Len(t, rules.Files.Data, 2)

	shadow := rules.Files.Data[0].(*mqlAuditdRuleFile)
	assert.Equal(t, "/etc/shadow", shadow.Path.Data)
	assert.Equal(t, "wa", shadow.Permissions.Data)
	assert.Equal(t, "identity", shadow.Keyname.Data)

	// A watch with no -p/-k still parses, with empty permissions and keyname.
	passwd := rules.Files.Data[1].(*mqlAuditdRuleFile)
	assert.Equal(t, "/etc/passwd", passwd.Path.Data)
	assert.Equal(t, "", passwd.Permissions.Data)
	assert.Equal(t, "", passwd.Keyname.Data)
}

func TestAuditdSyscallFieldOperatorParsing(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	// Exercises the reOperator ordering (>= must win over =/>) and a key-only
	// field with no operator.
	content := "-a always,exit -F arch=b64 -F auid>=1000 -F success!=0 -F exit -S execve -k t\n"

	var errs multierr.Errors
	rules.parse(content, &errs)
	require.NoError(t, errs.Deduplicate())
	require.Len(t, rules.Syscalls.Data, 1)

	got := map[string][2]string{} // key -> {op, value}
	keyOnly := []string{}
	for _, raw := range rules.Syscalls.Data[0].(*mqlAuditdRuleSyscall).Fields.Data {
		f := raw.(map[string]any)
		key, _ := f["key"].(string)
		op, hasOp := f["op"].(string)
		if !hasOp {
			keyOnly = append(keyOnly, key)
			continue
		}
		val, _ := f["value"].(string)
		got[key] = [2]string{op, val}
	}

	assert.Equal(t, [2]string{"=", "b64"}, got["arch"])
	assert.Equal(t, [2]string{">=", "1000"}, got["auid"])
	assert.Equal(t, [2]string{"!=", "0"}, got["success"])
	assert.Contains(t, keyOnly, "exit")
}

func TestAuditdRulesImmutable(t *testing.T) {
	t.Run("rules directory uses the last -e, as augenrules does", func(t *testing.T) {
		runtime := newAuditdFilesTestRuntime(t, map[string]string{
			"/etc/audit/rules.d/10-base.rules":     "-e 2\n",
			"/etc/audit/rules.d/99-override.rules": "-e 1\n",
		}, "/etc/audit/rules.d")
		rules := &mqlAuditdRules{MqlRuntime: runtime}
		assert.False(t, rules.GetImmutable().Data)
	})

	t.Run("rules directory ending in -e 2", func(t *testing.T) {
		runtime := newAuditdFilesTestRuntime(t, map[string]string{
			"/etc/audit/rules.d/10-base.rules":     "-e 1\n",
			"/etc/audit/rules.d/99-finalize.rules": "-e 2\n",
		}, "/etc/audit/rules.d")
		rules := &mqlAuditdRules{MqlRuntime: runtime}
		assert.True(t, rules.GetImmutable().Data)
	})

	t.Run("single rules file is locked by any -e 2", func(t *testing.T) {
		runtime := newAuditdFilesTestRuntime(t, map[string]string{
			"/etc/audit/audit.rules": "-e 2\n-e 1\n",
		})
		rules := &mqlAuditdRules{MqlRuntime: runtime}
		assert.Equal(t, "/etc/audit/audit.rules", rules.GetPath().Data)
		assert.True(t, rules.GetImmutable().Data)
	})

	t.Run("no -e control", func(t *testing.T) {
		runtime := newAuditdFilesTestRuntime(t, map[string]string{
			"/etc/audit/audit.rules": "-b 8192\n",
		})
		rules := &mqlAuditdRules{MqlRuntime: runtime}
		assert.False(t, rules.GetImmutable().Data)
	})
}

func TestAuditdRulesWatches(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	content := `
-w /etc/shadow -p aw -k identity
-w /etc/passwd
-w /etc/sudoers.d/ -p wa -k scope
-a always,exit -F path=/usr/bin/kmod -F perm=x -F auid>=1000 -F auid!=unset -F key=modules
-a always,exit -F dir=/etc/apparmor.d/ -F perm=wa -k mac
-a never,exit -F path=/tmp/excluded -F perm=wa
-a always,exit -F arch=b64 -S chmod -F path=/etc/hosts -k no-perm
-a always,exit -F arch=b64 -F path=/etc/sysconfig/network -F perm=wa -k network
-a always,exit -F arch=b32 -F path=/etc/sysconfig/network -F perm=wa -k network
-a always,exit -F path=/etc/NetworkManager/system-connections -k nm
-a always,exit -F arch=x86_64 -S all -F dir=/etc/NetworkManager/conf.d/ -k nm
`

	var errs multierr.Errors
	rules.parse(content, &errs)
	require.NoError(t, errs.Deduplicate())
	// -w rules are still reported as files, unchanged
	require.Len(t, rules.Files.Data, 3)

	type watch struct {
		path, keyname, typ, arch string
		permissions              []any
	}
	got := []watch{}
	for _, raw := range rules.Watches.Data {
		w := raw.(*mqlAuditdRuleWatch)
		got = append(got, watch{w.Path.Data, w.Keyname.Data, w.Type.Data, w.Arch.Data, w.Permissions.Data})
	}
	all := []any{"r", "w", "x", "a"}
	assert.Equal(t, []watch{
		{"/etc/shadow", "identity", "watch", "", []any{"w", "a"}},
		{"/etc/passwd", "", "watch", "", all},
		{"/etc/sudoers.d", "scope", "watch", "", []any{"w", "a"}},
		{"/usr/bin/kmod", "modules", "path", "", []any{"x"}},
		{"/etc/apparmor.d", "mac", "dir", "", []any{"w", "a"}},
		// the b32 twin of a b64 rule is its own watch, not the cached b64 one
		{"/etc/sysconfig/network", "network", "path", "b64", []any{"w", "a"}},
		{"/etc/sysconfig/network", "network", "path", "b32", []any{"w", "a"}},
		// without -F perm= and -S, every syscall on the path is audited
		{"/etc/NetworkManager/system-connections", "nm", "path", "", all},
		{"/etc/NetworkManager/conf.d", "nm", "dir", "b64", all},
	}, got)
}

func TestAuditdRulesDisablesSyscallAuditing(t *testing.T) {
	// Measured: openSUSE Leap 15.6, audit-3.0.6-150400.4.16.1, the packaged
	// /etc/audit/rules.d/audit.rules without its comments (2026-11-02).
	runtime := newAuditdFilesTestRuntime(t, map[string]string{
		"/etc/audit/rules.d/audit.rules":  "-D\n-a task,never\n",
		"/etc/audit/rules.d/50-net.rules": "-w /etc/sysconfig/network -p wa -k system-locale\n",
	}, "/etc/audit/rules.d")
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	disabled := rules.GetDisablesSyscallAuditing()
	require.NoError(t, disabled.Error)
	assert.True(t, disabled.Data)
	// the watch is still listed, the task rule keeps it from firing
	assert.Contains(t, watchPaths(t, rules), "watch:/etc/sysconfig/network")
}

func TestAuditdRuleSetDisablesSyscallAuditing(t *testing.T) {
	// Synthetic: task-list orderings and filters; no target showed these.
	tests := []struct {
		name  string
		rules string
		want  bool
	}{
		{"no task rule", "-a always,exit -F arch=b64 -S execve -k exec\n", false},
		{"never,task", "-a never,task\n", true},
		{"with a key", "-a never,task -F key=quiet\n", true},
		{"with -k", "-a task,never -k quiet\n", true},
		{"filtered by uid", "-a never,task -F uid=0\n", false},
		{"filtered by a comparison", "-a never,task -C uid!=euid\n", false},
		{"filtered never before an unfiltered one", "-a never,task -F uid=0\n-a never,task\n", true},
		{"filtered always first", "-a always,task -F auid>=1000\n-a never,task\n", false},
		{"unfiltered always first", "-a always,task\n-a never,task\n", false},
		{"prepended never", "-a always,task\n-A never,task\n", true},
		{"deleted", "-a never,task\n-d never,task\n", false},
		{"never on the exit list", "-a never,exit\n", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rules := newAuditdRuleSet(newAuditdRulesTestRuntime(t))
			var errs multierr.Errors
			rules.parse(tc.rules, &errs)
			require.NoError(t, errs.Deduplicate())
			assert.Equal(t, tc.want, rules.disablesSyscallAuditing())
		})
	}
}

func TestAuditdSyscallKeyFromField(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	// the form auditctl -l prints
	content := "-a always,exit -F arch=b64 -S adjtimex,settimeofday -F key=time-change\n"

	var errs multierr.Errors
	rules.parse(content, &errs)
	require.NoError(t, errs.Deduplicate())
	require.Len(t, rules.Syscalls.Data, 1)

	r := rules.Syscalls.Data[0].(*mqlAuditdRuleSyscall)
	assert.Equal(t, "time-change", r.Keyname.Data)
}

func TestAuditdSyscallPrependAndReversedAction(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	content := `
-A always,exit -F arch=b64 -S execve -k exec
-a exit,always -F arch=b64 -S mount -k mounts
`

	var errs multierr.Errors
	rules.parse(content, &errs)
	require.NoError(t, errs.Deduplicate())
	assert.Empty(t, rules.Controls.Data)
	require.Len(t, rules.Syscalls.Data, 2)

	for _, raw := range rules.Syscalls.Data {
		r := raw.(*mqlAuditdRuleSyscall)
		assert.Equal(t, "always", r.Action.Data, r.Keyname.Data)
		assert.Equal(t, "exit", r.List.Data, r.Keyname.Data)
	}
}

func TestAuditdRuleParsingMultibytePath(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	content := "-w /srv/données -p wa -k data\n"

	var errs multierr.Errors
	rules.parse(content, &errs)
	require.NoError(t, errs.Deduplicate())
	require.Len(t, rules.Files.Data, 1)

	f := rules.Files.Data[0].(*mqlAuditdRuleFile)
	assert.Equal(t, "/srv/données", f.Path.Data)
	assert.Equal(t, "wa", f.Permissions.Data)
	assert.Equal(t, "data", f.Keyname.Data)
}

func TestNaturalCompare(t *testing.T) {
	names := []string{"a.rules", "99-finalize.rules", "10-b.rules", "1-first.rules", "9-a.rules", "01-first.rules"}
	slices.SortFunc(names, naturalCompare)
	assert.Equal(t, []string{"01-first.rules", "1-first.rules", "9-a.rules", "10-b.rules", "99-finalize.rules", "a.rules"}, names)
}

func TestAuditdConfigTypedFields(t *testing.T) {
	cfg := &mqlAuditdConfig{}

	t.Run("absent keys report auditd's built-in defaults", func(t *testing.T) {
		params := map[string]any{}
		n, err := cfg.maxLogFile(params)
		require.NoError(t, err)
		assert.Equal(t, int64(0), n)
		n, err = cfg.numLogs(params)
		require.NoError(t, err)
		assert.Equal(t, int64(0), n)

		for _, fn := range []func(map[string]any) (string, error){cfg.maxLogFileAction, cfg.spaceLeftAction, cfg.adminSpaceLeftAction, cfg.diskFullAction} {
			v, err := fn(params)
			require.NoError(t, err)
			assert.Equal(t, "ignore", v)
		}
		v, _ := cfg.diskErrorAction(params)
		assert.Equal(t, "syslog", v)
		v, _ = cfg.actionMailAcct(params)
		assert.Equal(t, "root", v)
	})

	t.Run("configured values", func(t *testing.T) {
		params := map[string]any{
			"max_log_file":            "32",
			"num_logs":                "5",
			"max_log_file_action":     "keep_logs",
			"space_left_action":       "email",
			"admin_space_left_action": "single",
			"disk_full_action":        "halt",
			"disk_error_action":       "suspend",
			"action_mail_acct":        "auditors",
		}
		n, err := cfg.maxLogFile(params)
		require.NoError(t, err)
		assert.Equal(t, int64(32), n)
		n, _ = cfg.numLogs(params)
		assert.Equal(t, int64(5), n)
		v, _ := cfg.maxLogFileAction(params)
		assert.Equal(t, "keep_logs", v)
		v, _ = cfg.spaceLeftAction(params)
		assert.Equal(t, "email", v)
		v, _ = cfg.adminSpaceLeftAction(params)
		assert.Equal(t, "single", v)
		v, _ = cfg.diskFullAction(params)
		assert.Equal(t, "halt", v)
		v, _ = cfg.diskErrorAction(params)
		assert.Equal(t, "suspend", v)
		v, _ = cfg.actionMailAcct(params)
		assert.Equal(t, "auditors", v)
	})

	t.Run("a non-numeric size is an error, not a default", func(t *testing.T) {
		_, err := cfg.maxLogFile(map[string]any{"max_log_file": "8M"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "max_log_file")
	})
}

func TestAuditdConfigTypedFieldsMissingFile(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	raw, err := CreateResource(runtime, "auditd.config", map[string]*llx.RawData{})
	require.NoError(t, err)
	cfg := raw.(*mqlAuditdConfig)

	// a missing auditd.conf must not read as "configured at the defaults"
	assert.Error(t, cfg.GetMaxLogFile().Error)
	assert.Error(t, cfg.GetSpaceLeftAction().Error)
}

func TestParseAuditctlStatus(t *testing.T) {
	t.Run("numeric output", func(t *testing.T) {
		res, err := parseAuditctlStatus(`enabled 2
failure 1
pid 812
rate_limit 0
backlog_limit 8192
lost 3
backlog 0
backlog_wait_time 60000
backlog_wait_time_actual 0
loginuid_immutable 0 unlocked
`)
		require.NoError(t, err)
		assert.Equal(t, map[string]int64{
			"enabled": 2, "failure": 1, "pid": 812, "rate_limit": 0,
			"backlog_limit": 8192, "lost": 3, "backlog": 0,
		}, res)
	})

	t.Run("interpreted output from auditctl -i", func(t *testing.T) {
		res, err := parseAuditctlStatus("enabled enabled+immutable\nfailure panic\npid 1\nrate_limit 0\nbacklog_limit 64\nlost 0\nbacklog 0\n")
		require.NoError(t, err)
		assert.Equal(t, int64(2), res["enabled"])
		assert.Equal(t, int64(2), res["failure"])
	})

	t.Run("incomplete output", func(t *testing.T) {
		_, err := parseAuditctlStatus("enabled 1\n")
		require.Error(t, err)
	})
}

func TestInitAuditdStatus(t *testing.T) {
	runtimeWith := func(commands map[string]*mock.Command) *plugin.Runtime {
		conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{
			Commands: commands,
		}))
		require.NoError(t, err)
		return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
	}
	newRuntime := func(cmd *mock.Command) *plugin.Runtime {
		return runtimeWith(map[string]*mock.Command{"auditctl -s": cmd})
	}

	t.Run("reports the kernel audit status", func(t *testing.T) {
		args, _, err := initAuditdStatus(newRuntime(&mock.Command{
			Stdout: "enabled 1\nfailure 1\npid 812\nrate_limit 0\nbacklog_limit 8192\nlost 0\nbacklog 0\n",
		}), map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, int64(1), args["enabled"].Value)
		assert.Equal(t, int64(8192), args["backlogLimit"].Value)
	})

	t.Run("an unprivileged scan errors instead of reporting zeros", func(t *testing.T) {
		_, _, err := initAuditdStatus(newRuntime(&mock.Command{
			Stderr:     "Error sending status request (Operation not permitted)",
			ExitStatus: 1,
		}), map[string]*llx.RawData{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "Operation not permitted")
	})

	// Synthetic: root with PATH=/usr/local/bin:/usr/bin:/bin; no target
	// showed this. The shell output is what Ubuntu 27.04's sh printed for
	// the login user with that PATH.
	t.Run("auditctl is installed but not on the PATH", func(t *testing.T) {
		args, _, err := initAuditdStatus(runtimeWith(map[string]*mock.Command{
			"auditctl -s":           {Stderr: "sh: 1: auditctl: not found\n", ExitStatus: 127},
			"/usr/sbin/auditctl -s": {Stdout: "enabled 1\nfailure 1\npid 812\nrate_limit 0\nbacklog_limit 8192\nlost 0\nbacklog 0\n"},
		}), map[string]*llx.RawData{})
		require.NoError(t, err)
		assert.Equal(t, int64(812), args["pid"].Value)
	})
}

func watchPaths(t *testing.T, rules *mqlAuditdRules) []string {
	t.Helper()
	watches := rules.GetWatches()
	require.NoError(t, watches.Error)
	res := []string{}
	for _, raw := range watches.Data {
		w := raw.(*mqlAuditdRuleWatch)
		res = append(res, w.Type.Data+":"+w.Path.Data)
	}
	return res
}

func TestAuditdRulesDeleteWatchAcrossFiles(t *testing.T) {
	// A watch added in one rules file and removed in a later one (#11063).
	runtime := newAuditdFilesTestRuntime(t, map[string]string{
		"/etc/audit/rules.d/30-identity.rules": "-w /etc/shadow -p wa -k identity\n-w /etc/passwd -p wa -k identity\n",
		"/etc/audit/rules.d/99-local.rules":    "-W /etc/shadow -p wa -k identity\n",
	}, "/etc/audit/rules.d")
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	files := rules.GetFiles()
	require.NoError(t, files.Error)
	require.Len(t, files.Data, 1)
	assert.Equal(t, "/etc/passwd", files.Data[0].(*mqlAuditdRuleFile).Path.Data)
	assert.Equal(t, []string{"watch:/etc/passwd"}, watchPaths(t, rules))
	assert.Empty(t, controlValues(t, rules, "-W"), "a deletion is not a control")
}

func TestAuditdRulesDeleteWatchMustMatch(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	var errs multierr.Errors
	rules.parse(`
-W /etc/group -p wa -k identity
-w /etc/group -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /etc/passwd
-w /etc/sudoers.d/ -p wa -k scope
-W /etc/shadow -p wa -k other
-W /etc/shadow -p w -k identity
-W /etc/passwd -p rwxa
-W /etc/sudoers.d -p aw -k scope
`, &errs)
	require.NoError(t, errs.Deduplicate())
	rules.Controls.State = plugin.StateIsSet
	rules.Watches.State = plugin.StateIsSet

	// the -W before its -w removes nothing; a different key or permission set
	// is a different rule; a -w without -p is the same rule as -p rwxa; the
	// trailing slash and permission order do not matter
	assert.Equal(t, []string{"watch:/etc/group", "watch:/etc/shadow"}, watchPaths(t, rules))
	assert.Empty(t, rules.Controls.Data)
}

func TestAuditdRulesDeleteSyscallRule(t *testing.T) {
	runtime := newAuditdRulesTestRuntime(t)
	rules := &mqlAuditdRules{MqlRuntime: runtime}

	var errs multierr.Errors
	rules.parse(`
-a always,exit -F arch=b64 -S chmod,fchmod -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b32 -S chmod,fchmod -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S mount -F auid>=1000 -k mounts
-a always,exit -F path=/etc/shadow -F perm=aw -k identity
-d exit,always -F arch=b64 -S fchmod -S chmod -F auid>=1000 -F auid!=unset -k perm_mod
-d always,exit -F auid>=1000 -F arch=b64 -S mount -k mounts
-W /etc/shadow -p wa -k identity
`, &errs)
	require.NoError(t, errs.Deduplicate())
	rules.Syscalls.State = plugin.StateIsSet
	rules.Watches.State = plugin.StateIsSet
	rules.Controls.State = plugin.StateIsSet

	type rule struct{ arch, key string }
	got := []rule{}
	for _, raw := range rules.Syscalls.Data {
		r := raw.(*mqlAuditdRuleSyscall)
		got = append(got, rule{r.Arch.Data, r.Keyname.Data})
	}
	// the b64 perm_mod rule is deleted (action order and syscall order do not
	// matter), the mount rule is not (the kernel compares fields in order), and
	// -W removes the equivalent -F path= rule together with its watch
	assert.Equal(t, []rule{{"b32", "perm_mod"}, {"b64", "mounts"}}, got)
	assert.Empty(t, watchPaths(t, rules))
	assert.Empty(t, rules.Controls.Data)
}

func TestAuditdRuleIdentity(t *testing.T) {
	watch := func(path, perm string) string {
		return auditdRuleIdentity(true, "", "", nil, []string{"key=k"}, nil, path, perm)
	}
	assert.Equal(t, watch("/etc/audit/", "wa"), watch("/etc/audit", "aw"))
	assert.Equal(t, watch("/etc/passwd", ""), watch("/etc/passwd", "RWXA"))
	assert.NotEqual(t, watch("/", "wa"), watch("/etc", "wa"))

	syscall := func(syscalls ...any) string {
		return auditdRuleIdentity(false, "always", "exit", syscalls, []string{"path=/etc/shadow", "perm=wa", "key=k"}, nil, "", "")
	}
	assert.Equal(t, watch("/etc/shadow", "aw"), syscall(), "-w and -F path= describe the same kernel rule")
	assert.Equal(t, syscall(), syscall("all"))
	assert.Equal(t, syscall("open", "chmod"), syscall("chmod", "open", "chmod"))
	assert.NotEqual(t, syscall(), syscall("chmod"))

	withComparison := auditdRuleIdentity(false, "always", "exit", nil, nil, []string{"uid!=euid"}, "", "")
	assert.NotEqual(t, withComparison, auditdRuleIdentity(false, "always", "exit", nil, nil, nil, "", ""))
}

func newAuditdLoadedRules(t *testing.T, cmd *mock.Command) *mqlAuditdLoadedRules {
	t.Helper()
	return newAuditdLoadedRulesWithCommands(t, map[string]*mock.Command{"auditctl -l": cmd})
}

func newAuditdLoadedRulesWithCommands(t *testing.T, commands map[string]*mock.Command) *mqlAuditdLoadedRules {
	t.Helper()
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "rockylinux", Family: []string{"redhat", "linux", "unix"}},
	}, mock.WithData(&mock.TomlData{
		Commands: commands,
	}))
	require.NoError(t, err)
	return &mqlAuditdLoadedRules{MqlRuntime: &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}}
}

func readAuditctlList(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/auditctl-list/" + name)
	require.NoError(t, err)
	return string(data)
}

// The rules of testdata/auditctl-list/rules-loaded.txt as the kernel lists
// them: a path or dir rule without arch or syscalls comes back as a -w watch,
// `auid!=unset` as `auid!=-1`, `-k` on a syscall rule as `-F key=`, and the
// task list first.
func TestAuditdLoadedRules(t *testing.T) {
	rules := newAuditdLoadedRules(t, &mock.Command{Stdout: readAuditctlList(t, "arm64.txt")})

	syscalls, err := rules.syscalls()
	require.NoError(t, err)
	require.Len(t, syscalls, 12)

	never := syscalls[0].(*mqlAuditdRuleSyscall)
	assert.Equal(t, "never", never.Action.Data)
	assert.Equal(t, "task", never.List.Data)
	assert.Empty(t, never.Syscalls.Data)

	timeChange := syscalls[1].(*mqlAuditdRuleSyscall)
	assert.Equal(t, "b64", timeChange.Arch.Data)
	assert.Equal(t, []any{"settimeofday", "adjtimex"}, timeChange.Syscalls.Data)
	assert.Equal(t, "time-change", timeChange.Keyname.Data)

	emulation := syscalls[4].(*mqlAuditdRuleSyscall)
	assert.Equal(t, []any{"execve"}, emulation.Syscalls.Data)
	assert.Equal(t, []any{map[string]any{"field1": "uid", "op": "!=", "field2": "euid"}}, emulation.Comparisons.Data)
	assert.True(t, emulation.ExcludesUnsetAuid.Data, "auid!=-1 is auid!=unset")
	assert.Equal(t, plugin.StateIsNull, emulation.AuidMin.State&plugin.StateIsNull)

	access := syscalls[6].(*mqlAuditdRuleSyscall)
	assert.Contains(t, access.Fields.Data, map[string]any{"key": "exit", "op": "=", "value": "-EACCES"})
	assert.Equal(t, int64(1000), access.AuidMin.Data)

	mounts := syscalls[10].(*mqlAuditdRuleSyscall)
	assert.Equal(t, int64(1000), mounts.AuidMin.Data, "auid>999 is auid>=1000")

	// rules-loaded.txt ends with `-a never,task`, which the kernel lists first
	disabled, err := rules.disablesSyscallAuditing()
	require.NoError(t, err)
	assert.True(t, disabled)

	files, err := rules.files()
	require.NoError(t, err)
	assert.Len(t, files, 9)

	watches, err := rules.watches()
	require.NoError(t, err)
	got := []string{}
	for _, raw := range watches {
		w := raw.(*mqlAuditdRuleWatch)
		got = append(got, w.Type.Data+":"+w.Path.Data+":"+strings.Join(anyStrings(w.Permissions.Data), "")+":"+w.Keyname.Data)
	}
	assert.Equal(t, []string{
		"watch:/etc/localtime:wa:time-change",
		"watch:/etc/issue:wa:system-locale",
		"watch:/etc/hosts:wa:system-locale",
		"watch:/etc/sysconfig/network:wa:system-locale",
		"watch:/etc/NetworkManager:wa:system-locale",
		"watch:/etc/sudoers.d:wa:scope",
		"watch:/etc/sudoers:wa:scope",
		"path:/usr/bin/sudo:x:privileged",
		"watch:/var/log/lastlog:wa:logins",
		"watch:/var/run/faillock:wa:",
	}, got)
}

func anyStrings(list []any) []string {
	res := make([]string, len(list))
	for i := range list {
		res[i] = list[i].(string)
	}
	return res
}

// An auditctl whose syscall tables lack an architecture lists its rules by
// number; the arch still reads b32 or b64.
// Measured: testdata/auditctl-list/watch-shapes-rules.txt after openSUSE's
// default `-D` and `-a task,never`, loaded into the arm64 Linux 7.0 kernel of
// the Docker Desktop VM by auditctl 4.1.1 (Fedora 41) and listed by it and by
// auditctl 3.0.6 (openSUSE Leap 15.6), 2026-11-02. auditctl expands `perm=` on
// an arch rule into the syscalls of those classes and lists a rule without
// `perm=` as `-S all`; the openSUSE one lists b32 by number. The expected
// values are what the live scans of both containers returned.
func TestAuditdWatchShapes(t *testing.T) {
	want := []string{
		"path:/etc/sysconfig/network:b32:wa:b32only",
		"path:/etc/NetworkManager/system-connections::rwxa:nm-noperm",
		"dir:/etc/NetworkManager/conf.d:b64:wa:nm-dir",
		"path:/etc/hosts:b64:wa:hosts",
		"path:/etc/hosts:b32:wa:hosts",
		"path:/etc/shadow:b64:wa:shadow",
		"watch:/etc/passwd::wa:identity",
	}
	format := func(watches []any) []string {
		res := []string{}
		for _, raw := range watches {
			w := raw.(*mqlAuditdRuleWatch)
			res = append(res, w.Type.Data+":"+w.Path.Data+":"+w.Arch.Data+":"+strings.Join(anyStrings(w.Permissions.Data), "")+":"+w.Keyname.Data)
		}
		return res
	}

	for _, name := range []string{"watch-shapes-arm64.txt", "watch-shapes-arm64-numeric.txt"} {
		t.Run(name, func(t *testing.T) {
			rules := newAuditdLoadedRules(t, &mock.Command{Stdout: readAuditctlList(t, name)})
			watches, err := rules.watches()
			require.NoError(t, err)
			assert.Equal(t, want, format(watches))
			disabled, err := rules.disablesSyscallAuditing()
			require.NoError(t, err)
			assert.True(t, disabled)
		})
	}

	t.Run("on disk", func(t *testing.T) {
		runtime := newAuditdFilesTestRuntime(t, map[string]string{
			"/etc/audit/rules.d/audit.rules":  "-D\n-a task,never\n",
			"/etc/audit/rules.d/50-net.rules": readAuditctlList(t, "watch-shapes-rules.txt"),
		}, "/etc/audit/rules.d")
		rules := &mqlAuditdRules{MqlRuntime: runtime}
		watches := rules.GetWatches()
		require.NoError(t, watches.Error)
		assert.Equal(t, want, format(watches.Data))
	})
}

func TestAuditdLoadedRulesNumericArch(t *testing.T) {
	rules := newAuditdLoadedRules(t, &mock.Command{Stdout: readAuditctlList(t, "arm64-numeric-compat.txt")})

	syscalls, err := rules.syscalls()
	require.NoError(t, err)
	compat := syscalls[len(syscalls)-1].(*mqlAuditdRuleSyscall)
	assert.Equal(t, "b32", compat.Arch.Data)
	assert.Equal(t, []any{"74", "121"}, compat.Syscalls.Data)
	assert.Contains(t, compat.Fields.Data, map[string]any{"key": "arch", "op": "=", "value": "0x40000028"})
}

func TestAuditdArchName(t *testing.T) {
	assert.Equal(t, "b64", auditdArchName("b64"))
	assert.Equal(t, "b32", auditdArchName("0x40000028")) // ARM
	assert.Equal(t, "b32", auditdArchName("0x40000003")) // i386
	assert.Equal(t, "b64", auditdArchName("0xc000003e")) // x86_64
	assert.Equal(t, "b64", auditdArchName("0xC00000B7")) // aarch64
	assert.Equal(t, "b64", auditdArchName("x86_64"))     // machine names, by word size
	assert.Equal(t, "b64", auditdArchName("AARCH64"))
	assert.Equal(t, "b64", auditdArchName("ppc64le"))
	assert.Equal(t, "b32", auditdArchName("i686"))
	assert.Equal(t, "b32", auditdArchName("armv7l"))
	assert.Equal(t, "sparc", auditdArchName("sparc")) // unknown name stays
	assert.Equal(t, "0xzz", auditdArchName("0xzz"))   // not a number
}

// lines are what auditctl -l printed, rule by rule and in its order, so a
// check can match a rule as text.
func TestAuditdLoadedRulesLines(t *testing.T) {
	out := readAuditctlList(t, "arm64.txt")
	rules := newAuditdLoadedRules(t, &mock.Command{Stdout: out})

	lines, err := rules.lines()
	require.NoError(t, err)
	want := strings.Split(strings.TrimRight(out, "\n"), "\n")
	require.Len(t, lines, len(want))
	for i := range want {
		assert.Equal(t, want[i], lines[i])
	}
	assert.Equal(t, "-a never,task", lines[0])
	assert.Equal(t, "-w /etc/localtime -p wa -k time-change", lines[1])

	t.Run("blank lines and carriage returns are dropped", func(t *testing.T) {
		rules := newAuditdLoadedRules(t, &mock.Command{Stdout: "-w /etc/passwd -p wa -k identity\r\n\n-a never,task\n"})
		lines, err := rules.lines()
		require.NoError(t, err)
		assert.Equal(t, []any{"-w /etc/passwd -p wa -k identity", "-a never,task"}, lines)
	})

	t.Run("an error when auditctl cannot list the rules", func(t *testing.T) {
		rules := newAuditdLoadedRules(t, &mock.Command{Stderr: "You must be root to run this program.\n", ExitStatus: 4})
		_, err := rules.lines()
		require.Error(t, err)
	})
}

func TestAuditdLoadedRulesNoRules(t *testing.T) {
	rules := newAuditdLoadedRules(t, &mock.Command{Stdout: "No rules\n"})

	syscalls, err := rules.syscalls()
	require.NoError(t, err)
	assert.NotNil(t, syscalls)
	assert.Empty(t, syscalls)
	watches, err := rules.watches()
	require.NoError(t, err)
	assert.Empty(t, watches)
	lines, err := rules.lines()
	require.NoError(t, err)
	assert.NotNil(t, lines)
	assert.Empty(t, lines)
}

func TestAuditdLoadedRulesErrors(t *testing.T) {
	t.Run("the kernel refuses an unprivileged request", func(t *testing.T) {
		rules := newAuditdLoadedRules(t, &mock.Command{
			Stderr:     "Error sending rule list data request (Operation not permitted)\nThere was an error while processing parameters\n",
			ExitStatus: 255,
		})
		_, err := rules.watches()
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	})

	t.Run("auditctl refuses a user other than root", func(t *testing.T) {
		rules := newAuditdLoadedRules(t, &mock.Command{Stderr: "You must be root to run this program.\n", ExitStatus: 4})
		_, err := rules.syscalls()
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	})

	t.Run("auditctl is not installed", func(t *testing.T) {
		rules := newAuditdLoadedRulesWithCommands(t, map[string]*mock.Command{
			"auditctl -l":           {Stderr: "sh: line 1: auditctl: command not found\n", ExitStatus: 127},
			"/usr/sbin/auditctl -l": {Stderr: "sh: line 1: /usr/sbin/auditctl: No such file or directory\n", ExitStatus: 127},
			"/sbin/auditctl -l":     {Stderr: "sh: line 1: /sbin/auditctl: No such file or directory\n", ExitStatus: 127},
		})
		_, err := rules.files()
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_FOUND, llx.KindOf(err))
	})

	// Measured: Ubuntu 27.04 daily, auditd 4.2.1, 2026-12-10, as the login
	// user with PATH=/usr/local/bin:/usr/bin:/bin. The shell does not find
	// auditctl, /usr/sbin/auditctl refuses the user.
	t.Run("auditctl is installed but not on the PATH", func(t *testing.T) {
		rules := newAuditdLoadedRulesWithCommands(t, map[string]*mock.Command{
			"auditctl -l":           {Stderr: "sh: 1: auditctl: not found\n", ExitStatus: 127},
			"/usr/sbin/auditctl -l": {Stderr: "You must be root to run this program.\n", ExitStatus: 4},
		})
		_, err := rules.files()
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	})

	// Synthetic: root with the same PATH; no target showed this.
	t.Run("root lists the rules from /usr/sbin", func(t *testing.T) {
		rules := newAuditdLoadedRulesWithCommands(t, map[string]*mock.Command{
			"auditctl -l":           {Stderr: "sh: 1: auditctl: not found\n", ExitStatus: 127},
			"/usr/sbin/auditctl -l": {Stdout: "-w /etc/passwd -p wa -k identity\n"},
		})
		lines, err := rules.lines()
		require.NoError(t, err)
		assert.Equal(t, []any{"-w /etc/passwd -p wa -k identity"}, lines)
	})

	t.Run("another failure is an unclassified error", func(t *testing.T) {
		rules := newAuditdLoadedRules(t, &mock.Command{Stderr: "Error receiving audit netlink packet (No buffer space available)\n", ExitStatus: 1})
		_, err := rules.files()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "No buffer space available")
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	})

	t.Run("a connection that cannot run commands", func(t *testing.T) {
		conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix"}}})
		require.NoError(t, err)
		rules := &mqlAuditdLoadedRules{MqlRuntime: &plugin.Runtime{Connection: &noCommandConnection{Connection: conn}}}
		_, err = rules.watches()
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err))
	})
}
