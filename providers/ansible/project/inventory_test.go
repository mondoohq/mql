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

// An inventory/ directory commonly holds a static file next to a dynamic
// inventory plugin config and an inventory script. Only the static file has
// hosts that can be read without running anything; the others used to become
// groups named after their config keys (`plugin`, `regions`) and hosts named
// after script lines. Synthetic.
func TestLoadInventorySkipsDynamicSources(t *testing.T) {
	root := t.TempDir()
	write := func(rel, content string, mode os.FileMode) {
		p := filepath.Join(root, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), mode))
	}
	write("inventory/static.ini", "[web]\nweb1\nweb2\n", 0o644)
	write("inventory/aws_ec2.yml", "plugin: amazon.aws.aws_ec2\nregions:\n  - us-east-1\nkeyed_groups:\n  - key: tags\n", 0o644)
	write("inventory/ec2.py", "#!/usr/bin/env python3\nimport json\nprint(json.dumps({}))\n", 0o755)
	write("inventory/README.md", "Inventory notes\nrun ec2.py for hosts\n", 0o644)

	inv, err := loadInventory(root)
	require.NoError(t, err)
	require.NotNil(t, inv)

	var groups, hosts []string
	for _, g := range inv.Groups {
		groups = append(groups, g.Name)
	}
	for _, h := range inv.Hosts {
		hosts = append(hosts, h.Name)
	}
	assert.Equal(t, []string{"web"}, groups)
	assert.Equal(t, []string{"web1", "web2"}, hosts)
}

func TestIsStaticInventory(t *testing.T) {
	// Synthetic: a plugin config is a mapping with a string `plugin` key.
	assert.False(t, isStaticInventory("inventory/gcp.yml", []byte("plugin: google.cloud.gcp_compute\nprojects: [p]\n")))
	assert.False(t, isStaticInventory("inventory/gcp.yaml", []byte("---\nplugin: constructed\n")))
	// Synthetic: a static YAML inventory with a group that has a `plugin`
	// child mapping is still static; only a top-level string value counts.
	assert.True(t, isStaticInventory("inventory/hosts.yml", []byte("all:\n  hosts:\n    web1:\n")))
	// Synthetic: an inventory script, whatever its extension.
	assert.False(t, isStaticInventory("inventory/hosts", []byte("#!/bin/sh\necho '{}'\n")))
	// Synthetic: extensions Ansible ignores in an inventory directory.
	assert.False(t, isStaticInventory("inventory/README.md", []byte("host1\n")))
	assert.False(t, isStaticInventory("inventory/hosts~", []byte("host1\n")))
	assert.False(t, isStaticInventory("inventory/old.retry", []byte("host1\n")))
	// Synthetic: plain INI is static.
	assert.True(t, isStaticInventory("inventory/hosts", []byte("[web]\nweb1\n")))
}

func inventoryMaps(inv *Inventory) (map[string]*InventoryGroup, map[string]*InventoryHost) {
	groups := map[string]*InventoryGroup{}
	for _, g := range inv.Groups {
		groups[g.Name] = g
	}
	hosts := map[string]*InventoryHost{}
	for _, h := range inv.Hosts {
		hosts[h.Name] = h
	}
	return groups, hosts
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	}
}

// Synthetic: INI inventory syntax from the inventory guide; no target showed
// this.
func TestParseINIInventorySyntax(t *testing.T) {
	b := newInventoryBuilder()
	parseINIInventory(b, []byte(`
[web]  # front end
web[01:03].example.com
db.example.com:5432 ansible_ssh_common_args="-o StrictHostKeyChecking=no" ansible_port=2222 # primary
node[a:c] ansible_host=10.0.0.1 enabled=True ratio=0.5 name='quoted' code=007

[web:vars]
http_port=8080
greeting="hello world"
`))
	inv := b.result()
	groups, hosts := inventoryMaps(inv)

	require.Contains(t, groups, "web")
	assert.NotContains(t, groups, "web]  # front end")
	assert.ElementsMatch(t, []string{
		"web01.example.com", "web02.example.com", "web03.example.com",
		"db.example.com", "nodea", "nodeb", "nodec",
	}, groups["web"].Hosts)

	db := hosts["db.example.com"]
	require.NotNil(t, db)
	assert.Equal(t, "-o StrictHostKeyChecking=no", db.Vars["ansible_ssh_common_args"])
	// The explicit variable wins over the port in the host pattern.
	assert.Equal(t, int64(2222), db.Vars["ansible_port"])
	assert.NotContains(t, db.Vars, "StrictHostKeyChecking")
	assert.NotContains(t, db.Vars, "#")

	n := hosts["nodeb"]
	require.NotNil(t, n)
	assert.Equal(t, "10.0.0.1", n.Vars["ansible_host"])
	assert.Equal(t, true, n.Vars["enabled"])
	assert.Equal(t, 0.5, n.Vars["ratio"])
	assert.Equal(t, "quoted", n.Vars["name"])
	assert.Equal(t, "007", n.Vars["code"])

	assert.Equal(t, int64(8080), groups["web"].Vars["http_port"])
	assert.Equal(t, "hello world", groups["web"].Vars["greeting"])
}

func TestExpandHostPattern(t *testing.T) {
	// Synthetic: host patterns from the inventory guide and Ansible's
	// parse_address; no target showed this.
	port := func(n int64) *int64 { return &n }
	tests := []struct {
		pattern string
		hosts   []string
		port    *int64
	}{
		{"web1", []string{"web1"}, nil},
		{"db:5432", []string{"db"}, port(5432)},
		{"[2001:db8::1]:22", []string{"2001:db8::1"}, port(22)},
		{"2001:db8::1", []string{"2001:db8::1"}, nil},
		{"web[1:3]", []string{"web1", "web2", "web3"}, nil},
		{"web[01:10:5]", []string{"web01", "web06"}, nil},
		{"web[1:2]:2222", []string{"web1", "web2"}, port(2222)},
		{"r[a:b]-[1:2]", []string{"ra-1", "ra-2", "rb-1", "rb-2"}, nil},
		{"web[01:3]", []string{"web[01:3]"}, nil},
		{"h[0:99999999]", []string{"h[0:99999999]"}, nil},
		// Synthetic: signed or overflowing bounds are not ranges and must
		// not expand; no target showed this.
		{"h[-9223372036854775808:9223372036854775807]", []string{"h[-9223372036854775808:9223372036854775807]"}, nil},
		{"h[9223372036854775806:9223372036854775807:2]", []string{"h9223372036854775806"}, nil},
		{"h[+1:2]", []string{"h[+1:2]"}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.pattern, func(t *testing.T) {
			hosts, p := expandHostPattern(tt.pattern)
			assert.Equal(t, tt.hosts, hosts)
			assert.Equal(t, tt.port, p)
		})
	}
}

// Synthetic: group_vars/host_vars layouts the host_group_vars plugin reads;
// no target showed this. Extension-less and .json files count, files for
// names outside the inventory add nothing, and the playbook-adjacent
// (project root) files override the inventory-adjacent ones.
func TestLoadInventoryVarsFiles(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"inventory/hosts":                    "[web]\nhost1\n",
		"inventory/group_vars/web/main.yml":  "level: inventory\ninv_only: yes\n",
		"inventory/group_vars/web/.x.yml":    "hidden: true\n",
		"inventory/group_vars/web/notes.md":  "notes: true\n",
		"inventory/group_vars/web/sub/a.yml": "nested: true\n",
		"group_vars/web.yml":                 "level: playbook\n",
		"group_vars/all":                     "from_all: 1\n",
		"group_vars/ghost.yml":               "x: 1\n",
		"host_vars/host1.json":               `{"json_var": "j"}`,
		"host_vars/phantom.yml":              "y: 2\n",
	})

	inv, err := loadInventory(root)
	require.NoError(t, err)
	require.NotNil(t, inv)
	require.NoError(t, inv.Err)
	groups, hosts := inventoryMaps(inv)

	assert.Equal(t, "playbook", groups["web"].Vars["level"])
	assert.Equal(t, "yes", groups["web"].Vars["inv_only"])
	assert.Equal(t, true, groups["web"].Vars["nested"])
	assert.NotContains(t, groups["web"].Vars, "hidden")
	assert.NotContains(t, groups["web"].Vars, "notes")
	assert.Equal(t, 1, groups["all"].Vars["from_all"])
	assert.NotContains(t, groups, "ghost")
	assert.Equal(t, "j", hosts["host1"].Vars["json_var"])
	assert.NotContains(t, hosts, "phantom")
}

// Synthetic: a duplicate key, which yaml.v3 rejects; no target showed this.
// The other files still load and the error is kept on the inventory.
func TestLoadInventoryKeepsParseErrors(t *testing.T) {
	root := t.TempDir()
	writeTree(t, root, map[string]string{
		"inventory/a.yml":   "all:\n  hosts:\n    h1:\n    h1:\n",
		"inventory/b.ini":   "[db]\ndb1\n",
		"group_vars/db.yml": "port: 1\nport: 2\n",
	})
	inv, err := loadInventory(root)
	require.NoError(t, err)
	require.NotNil(t, inv)
	require.Error(t, inv.Err)
	assert.Contains(t, inv.Err.Error(), "a.yml")
	assert.Contains(t, inv.Err.Error(), "db.yml")
	_, hosts := inventoryMaps(inv)
	assert.Contains(t, hosts, "db1")
}
