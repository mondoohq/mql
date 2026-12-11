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

// A role whose tasks use `notify:` and `tags:` as scalars, and whose handler
// file uses a `when:` list, used to fail to decode and be dropped from the
// project. It also keeps Molecule scenarios under its own molecule/ directory.
// Synthetic.
func TestLoadRolesKeepsTolerantShapes(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string) {
		p := filepath.Join(root, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	write("roles/nginx/tasks/main.yml", `---
- name: install
  package: {name: nginx}
  become: yes
  tags: packages
- name: config
  template: {src: nginx.conf.j2, dest: /etc/nginx/nginx.conf}
  notify: restart nginx
- include_tasks:
    file: tls.yml
`)
	write("roles/nginx/handlers/main.yml", "- name: restart nginx\n  service: {name: nginx, state: restarted}\n  when:\n    - nginx_enabled\n")
	write("roles/nginx/meta/main.yml", "galaxy_info:\n  min_ansible_version: 2.10\n")
	write("roles/nginx/molecule/default/molecule.yml", "driver: {name: docker}\n")
	write("roles/nginx/molecule/resources/playbooks/prepare.yml", "- hosts: all\n")

	roles, err := loadRoles(filepath.Join(root, "roles"))
	require.NoError(t, err)
	require.Len(t, roles, 1)
	r := roles[0]
	require.Len(t, r.Tasks, 3)
	assert.Equal(t, []string{"packages"}, []string(r.Tasks[0].Tags))
	assert.True(t, r.Tasks[0].Become.Value)
	assert.Equal(t, []string{"restart nginx"}, []string(r.Tasks[1].Notify))
	assert.Equal(t, "tls.yml", string(r.Tasks[2].IncludeTasks))
	require.Len(t, r.Handlers, 1)
	// An unquoted version is a YAML float; 2.10 must not read as 2.1.
	assert.Equal(t, "2.10", r.Meta.MinAnsibleVersion)
	assert.Equal(t, []string{"default"}, r.MoleculeScenarios)
}
