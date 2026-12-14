// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeConfig(t *testing.T, content string) *Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ansible.cfg")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	cfg := loadConfig(path)
	require.NotNil(t, cfg)
	return cfg
}

// The expected values below follow Ansible's ConfigManager (later ini entries
// of an option override earlier ones; boolean options convert non-strictly)
// and its ConfigParser(inline_comment_prefixes=(';',)).
func TestLoadConfigHostKeyChecking(t *testing.T) {
	tests := []struct {
		name string
		cfg  string
		want bool
	}{
		// Synthetic: no host_key_checking anywhere keeps Ansible's default.
		{"unset", "[defaults]\ninventory = hosts\n", true},
		// Synthetic: set only in [defaults].
		{"defaults only", "[defaults]\nhost_key_checking = False\n", false},
		// Synthetic: set only in [ssh_connection].
		{"ssh_connection only", "[ssh_connection]\nhost_key_checking = False\n", false},
		// Synthetic: [ssh_connection] is read after [defaults] and wins.
		{"ssh_connection overrides defaults", "[defaults]\nhost_key_checking = True\n\n[ssh_connection]\nhost_key_checking = False\n", false},
		{"ssh_connection re-enables", "[defaults]\nhost_key_checking = False\n\n[ssh_connection]\nhost_key_checking = yes\n", true},
		// Synthetic: section order in the file does not matter.
		{"ssh_connection first in file", "[ssh_connection]\nhost_key_checking = False\n\n[defaults]\nhost_key_checking = True\n", false},
		// Synthetic: Ansible's short boolean spellings.
		{"short false", "[defaults]\nhost_key_checking = f\n", false},
		{"short no", "[defaults]\nhost_key_checking = n\n", false},
		// Synthetic: non-strict conversion turns an unknown value into false.
		{"unknown value", "[defaults]\nhost_key_checking = disabled\n", false},
		{"empty value", "[defaults]\nhost_key_checking =\n", false},
		// Synthetic: a trailing `;` comment is not part of the value.
		{"inline comment", "[defaults]\nhost_key_checking = False ; lab hosts only\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, writeConfig(t, tt.cfg).HostKeyChecking)
		})
	}
}

func TestLoadConfigPrivilegeEscalation(t *testing.T) {
	// Synthetic: short boolean spelling and inline comments on both settings.
	cfg := writeConfig(t, "[privilege_escalation]\nbecome = t ; always\nbecome_user = admin\t; ops account\n")
	assert.True(t, cfg.Become)
	assert.Equal(t, "admin", cfg.BecomeUser)
	assert.Equal(t, "t", cfg.Sections["privilege_escalation"]["become"])
}

func TestStripInlineComment(t *testing.T) {
	// Synthetic: a `;` without whitespace before it is part of the value, as
	// in Python's configparser.
	assert.Equal(t, "a;b", stripInlineComment("a;b"))
	assert.Equal(t, "a", stripInlineComment("a ;b"))
	assert.Equal(t, "a", stripInlineComment("a\t; b"))
	assert.Equal(t, ";a", stripInlineComment(";a"))
	assert.Equal(t, "", stripInlineComment(""))
}

// The ssh arguments Ansible passes can turn host-key checking off even when
// host_key_checking is unset. The expected values follow the ssh command line
// Ansible's ssh connection plugin builds (ssh_args, then
// `-o StrictHostKeyChecking=no` when host_key_checking is off, then
// ssh_common_args and ssh_extra_args) and ssh's rule that the first value of
// an option wins.
func TestLoadConfigHostKeyCheckingSSHArgs(t *testing.T) {
	tests := []struct {
		name string
		cfg  string
		want bool
	}{
		// Synthetic: the common way to disable checking through ssh_args.
		{"ssh_args no", "[ssh_connection]\nssh_args = -C -o ControlMaster=auto -o ControlPersist=60s -o StrictHostKeyChecking=no\n", false},
		{"ssh_args off joined", "[ssh_connection]\nssh_args = -oStrictHostKeyChecking=off\n", false},
		{"ssh_args lower-case key", "[ssh_connection]\nssh_args = -o stricthostkeychecking=no\n", false},
		{"ssh_args quoted space form", "[ssh_connection]\nssh_args = -o 'StrictHostKeyChecking no'\n", false},
		{"ssh_extra_args no", "[ssh_connection]\nssh_extra_args = -o StrictHostKeyChecking=no\n", false},
		{"ssh_common_args no", "[ssh_connection]\nssh_common_args = -o StrictHostKeyChecking=no\n", false},
		// Synthetic: accept-new still refuses a changed key.
		{"accept-new", "[ssh_connection]\nssh_args = -o StrictHostKeyChecking=accept-new\n", true},
		// Synthetic: accept-new with no known-hosts file accepts every key.
		{"accept-new without known hosts", "[ssh_connection]\nssh_args = -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/dev/null\n", false},
		{"explicit yes", "[ssh_connection]\nssh_args = -o StrictHostKeyChecking=yes\n", true},
		// Synthetic: ssh_args comes before the option host_key_checking adds,
		// and ssh keeps the first value.
		{"ssh_args yes beats host_key_checking off", "[defaults]\nhost_key_checking = False\n[ssh_connection]\nssh_args = -o StrictHostKeyChecking=yes\n", true},
		// Synthetic: host_key_checking off comes before ssh_extra_args.
		{"host_key_checking off beats extra yes", "[defaults]\nhost_key_checking = False\n[ssh_connection]\nssh_extra_args = -o StrictHostKeyChecking=yes\n", false},
		{"first of two wins", "[ssh_connection]\nssh_args = -o StrictHostKeyChecking=no -o StrictHostKeyChecking=yes\n", false},
		// Synthetic: ssh_args in [defaults] is not read by the ssh plugin.
		{"ssh_args in wrong section", "[defaults]\nssh_args = -o StrictHostKeyChecking=no\n", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, writeConfig(t, tt.cfg).HostKeyChecking)
		})
	}
}

func TestSplitShellArgs(t *testing.T) {
	// Synthetic: words, single and double quotes, repeated whitespace.
	assert.Equal(t, []string{"-o", "A=b c", "-C", "x y"}, splitShellArgs(`-o 'A=b c'   -C "x y"`))
	assert.Equal(t, []string{""}, splitShellArgs(`''`))
	assert.Nil(t, splitShellArgs("  "))
}

// Synthetic: configparser syntax that Ansible reads from ansible.cfg; no target
// showed this. A `:` delimiter, an upper-case option name and a continuation
// line must all reach the typed settings.
func TestParseINIConfigparserSyntax(t *testing.T) {
	cfg := writeConfig(t, `[defaults]
host_key_checking: False
Remote_User = deploy

[privilege_escalation]
BECOME = true

[ssh_connection]
ssh_args = -o ControlMaster=auto
    -o StrictHostKeyChecking=no ; trailing comment
`)
	assert.False(t, cfg.HostKeyChecking)
	assert.True(t, cfg.Become)
	assert.Equal(t, "deploy", cfg.Sections["defaults"]["remote_user"])
	assert.Equal(t, "-o ControlMaster=auto\n-o StrictHostKeyChecking=no", cfg.Sections["ssh_connection"]["ssh_args"])
}

func TestShlexSplitComments(t *testing.T) {
	// Synthetic: shlex.split(..., comments=True) behaviour; no target showed this.
	assert.Equal(t, []string{"web1", "a=b c", "d=e"}, shlexSplit(`web1 a="b c" d=e # note`, true))
	assert.Equal(t, []string{"h", "x=1"}, shlexSplit(`h x=1#tail`, true))
	assert.Equal(t, []string{"h", "x=#1"}, shlexSplit(`h x='#1'`, true))
	assert.Equal(t, []string{`a"b`, `c\d`, "e f"}, shlexSplit(`"a\"b" "c\d" e\ f`, true))
	assert.Equal(t, []string{"a", "#b"}, shlexSplit(`a #b`, false))
}
