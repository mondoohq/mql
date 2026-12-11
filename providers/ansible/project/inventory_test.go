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
