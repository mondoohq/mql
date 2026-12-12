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

// A project that keeps roles in roles/requirements.yml and collections in
// collections/requirements.yml used to report only the first file. Synthetic.
func TestLoadRequirementsMergesFiles(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	write("requirements.yml", "roles:\n  - name: geerlingguy.docker\n    version: 7.4.1\ncollections:\n  - name: community.general\n    version: 9.0.0\n")
	// Old-style bare list; repeats the docker role identically.
	write("roles/requirements.yml", "- name: geerlingguy.docker\n  version: 7.4.1\n- src: https://github.com/example/role-ntp\n  name: ntp\n  scm: git\n")
	// The same collection pinned to another version is kept, not hidden.
	write("collections/requirements.yml", "collections:\n  - name: community.general\n    version: 8.6.0\n  - amazon.aws\n")

	req, err := loadRequirements(root)
	require.NoError(t, err)
	require.NotNil(t, req)
	assert.Equal(t, filepath.Join(root, "requirements.yml"), req.Path)

	var roles []string
	for _, r := range req.Roles {
		roles = append(roles, r.Name+"@"+r.Version)
	}
	assert.Equal(t, []string{"geerlingguy.docker@7.4.1", "ntp@"}, roles)

	var cols []string
	for _, c := range req.Collections {
		cols = append(cols, c.Name+"@"+c.Version)
	}
	assert.Equal(t, []string{"community.general@9.0.0", "community.general@8.6.0", "amazon.aws@"}, cols)
}

func TestLoadRequirementsOnlyNestedFile(t *testing.T) {
	// Synthetic: no root file; the path is the nested one.
	root := t.TempDir()
	p := filepath.Join(root, "collections", "requirements.yml")
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, []byte("collections:\n  - ansible.posix\n"), 0o644))

	req, err := loadRequirements(root)
	require.NoError(t, err)
	require.NotNil(t, req)
	assert.Equal(t, p, req.Path)
	require.Len(t, req.Collections, 1)
	assert.Equal(t, "ansible.posix", req.Collections[0].Name)
}

func TestLoadRequirementsNone(t *testing.T) {
	// Synthetic: no requirements file, or only an unparseable one, is nil.
	root := t.TempDir()
	req, err := loadRequirements(root)
	require.NoError(t, err)
	assert.Nil(t, req)

	require.NoError(t, os.WriteFile(filepath.Join(root, "requirements.yml"), []byte("roles: [unterminated"), 0o644))
	req, err = loadRequirements(root)
	require.NoError(t, err)
	assert.Nil(t, req)
}

// Synthetic: unquoted numeric versions; no target showed this. They keep their
// source text instead of being dropped (int) or rounded (1.10 to 1.1).
func TestParseRequirementsKeepsVersionText(t *testing.T) {
	roles, collections, ok := parseRequirements([]byte(`roles:
  - name: geerlingguy.docker
    version: 7
  - src: example.ntp
    version: 1.10
collections:
  - name: community.general
    version: 2.1
  - name: ansible.posix
    version: 1.10
`))
	require.True(t, ok)
	require.Len(t, roles, 2)
	assert.Equal(t, "7", roles[0].Version)
	assert.Equal(t, "1.10", roles[1].Version)
	assert.Equal(t, "example.ntp", roles[1].Name)
	require.Len(t, collections, 2)
	assert.Equal(t, "2.1", collections[0].Version)
	assert.Equal(t, "1.10", collections[1].Version)

	roles, _, ok = parseRequirements([]byte("- name: old.style\n  version: 3.10\n- bare.role\n"))
	require.True(t, ok)
	require.Len(t, roles, 2)
	assert.Equal(t, "3.10", roles[0].Version)
	assert.Equal(t, "bare.role", roles[1].Src)
}
