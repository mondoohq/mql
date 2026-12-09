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
