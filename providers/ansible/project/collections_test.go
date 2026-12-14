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

// writeFile creates root/rel with content, making parent directories.
func writeFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	p := filepath.Join(root, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	return p
}

// Real-world: ansible-collections/community.aws galaxy.yml (main), fetched
// 2026-12-10. Names a license file instead of SPDX identifiers and writes the
// tags as a flow list.
const communityAWSGalaxy = `---
namespace: community
name: aws
version: 13.0.0-dev0
readme: README.md
authors:
  - Ansible (https://github.com/ansible)
description: A variety of Ansible content to help automate the management of AWS services.
license_file: COPYING
tags: [community, aws, cloud, amazon]
dependencies:
  amazon.aws: '>=13.0.0-dev0'
repository: https://github.com/ansible-collections/community.aws
documentation: https://ansible-collections.github.io/community.aws/branch/main/collections/community/aws/index.html
homepage: https://github.com/ansible-collections/community.aws
issues: https://github.com/ansible-collections/community.aws/issues?q=is%3Aissue+is%3Aopen+sort%3Aupdated-desc
build_ignore:
  - '*cloud-config-aws.ini'
  - '*cloud-config-aws.yml'
  - 'changelogs/.plugin-cache.yaml'
`

// Measured: ansible-galaxy collection init acme.webstack, ansible-core
// 2.19.14, 2026-12-10, with the template's comment lines removed.
const galaxyInitTemplate = `namespace: acme
name: webstack
version: 1.0.0
readme: README.md
authors:
- your name <example@domain.com>
description: your collection description
license:
- GPL-2.0-or-later
license_file: ''
tags: []
dependencies: {}
repository: http://example.com/repository
documentation: http://docs.example.com
homepage: http://example.com
issues: http://example.com/issue/tracker
build_ignore: []
`

func TestDecodeManifest(t *testing.T) {
	t.Run("community.aws", func(t *testing.T) {
		m, err := decodeManifest([]byte(communityAWSGalaxy))
		require.NoError(t, err)
		require.NotNil(t, m)
		assert.Equal(t, "community", m.Namespace)
		assert.Equal(t, "aws", m.Name)
		assert.Equal(t, "13.0.0-dev0", m.Version)
		assert.Equal(t, "A variety of Ansible content to help automate the management of AWS services.", m.Description)
		assert.Equal(t, []string{"Ansible (https://github.com/ansible)"}, m.Authors)
		assert.Empty(t, m.License)
		assert.Equal(t, "COPYING", m.LicenseFile)
		assert.Equal(t, []string{"community", "aws", "cloud", "amazon"}, m.Tags)
		assert.Equal(t, map[string]string{"amazon.aws": ">=13.0.0-dev0"}, m.Dependencies)
		assert.Equal(t, "https://github.com/ansible-collections/community.aws", m.Repository)
		assert.Equal(t, "https://github.com/ansible-collections/community.aws", m.Homepage)
		assert.Equal(t, "https://ansible-collections.github.io/community.aws/branch/main/collections/community/aws/index.html", m.Documentation)
		assert.Equal(t, "https://github.com/ansible-collections/community.aws/issues?q=is%3Aissue+is%3Aopen+sort%3Aupdated-desc", m.Issues)
		assert.Equal(t, []string{"*cloud-config-aws.ini", "*cloud-config-aws.yml", "changelogs/.plugin-cache.yaml"}, m.BuildIgnore)
	})

	t.Run("ansible-galaxy init template", func(t *testing.T) {
		m, err := decodeManifest([]byte(galaxyInitTemplate))
		require.NoError(t, err)
		require.NotNil(t, m)
		assert.Equal(t, []string{"GPL-2.0-or-later"}, m.License)
		assert.Equal(t, "", m.LicenseFile)
		assert.Equal(t, []string{"your name <example@domain.com>"}, m.Authors)
		assert.Empty(t, m.Tags)
		assert.Empty(t, m.Dependencies)
		assert.Empty(t, m.BuildIgnore)
		assert.Equal(t, "http://example.com/issue/tracker", m.Issues)
	})

	t.Run("single values and numeric ranges", func(t *testing.T) {
		// Synthetic: galaxy.yml accepts one license string; authors written
		// as a string and an unquoted numeric range occur in hand-written
		// files. No target showed these.
		m, err := decodeManifest([]byte("namespace: acme\nname: util\nversion: 2.0.0\nauthors: Jane Doe\nlicense: MIT\ndependencies:\n  ansible.utils: 2\n  ansible.netcommon: '*'\n  ansible.posix: 1.10\n"))
		require.NoError(t, err)
		require.NotNil(t, m)
		assert.Equal(t, []string{"Jane Doe"}, m.Authors)
		assert.Equal(t, []string{"MIT"}, m.License)
		assert.Equal(t, map[string]string{"ansible.utils": "2", "ansible.netcommon": "*", "ansible.posix": "1.10"}, m.Dependencies)
	})

	t.Run("not a collection manifest", func(t *testing.T) {
		// Synthetic: a galaxy.yml with neither namespace nor name.
		m, err := decodeManifest([]byte("version: 1.0.0\n"))
		require.NoError(t, err)
		assert.Nil(t, m)
	})

	t.Run("malformed", func(t *testing.T) {
		// Synthetic: broken YAML and a top-level list.
		_, err := decodeManifest([]byte("namespace: [acme\n"))
		assert.Error(t, err)
		_, err = decodeManifest([]byte("- namespace: acme\n"))
		assert.Error(t, err)
	})
}

func TestLoadManifest(t *testing.T) {
	root := t.TempDir()
	m, err := loadManifest(root)
	require.NoError(t, err)
	assert.Nil(t, m, "absent galaxy.yml")

	path := writeFile(t, root, "galaxy.yml", communityAWSGalaxy)
	m, err = loadManifest(root)
	require.NoError(t, err)
	require.NotNil(t, m)
	assert.Equal(t, path, m.Path)

	writeFile(t, root, "galaxy.yml", "namespace: [acme\n")
	_, err = loadManifest(root)
	require.Error(t, err)
	assert.Contains(t, err.Error(), path)
}

// A galaxy.yml symlinked to a file outside the project must not be read.
// Synthetic.
func TestLoadManifestSymlinkOutsideRoot(t *testing.T) {
	outside := writeFile(t, t.TempDir(), "galaxy.yml", communityAWSGalaxy)
	root := t.TempDir()
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "galaxy.yml")))

	m, err := loadManifest(root)
	require.NoError(t, err)
	assert.Nil(t, m)
}

func TestDecodeRequiresAnsible(t *testing.T) {
	// Real-world: ansible-collections/community.aws meta/runtime.yml (main),
	// first lines, fetched 2026-12-10.
	v, err := decodeRequiresAnsible([]byte("---\nrequires_ansible: '>=2.18.0'\naction_groups:\n  aws:\n    - aws_s3_bucket_info\n"))
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.Equal(t, ">=2.18.0", *v)

	// Measured: the meta/runtime.yml written by ansible-galaxy collection
	// init (ansible-core 2.19.14) has requires_ansible commented out.
	v, err = decodeRequiresAnsible([]byte("#SPDX-License-Identifier: MIT-0\n---\n# Collections must specify a minimum required ansible version to upload\n# to galaxy\n# requires_ansible: '>=2.9.10'\n"))
	require.NoError(t, err)
	assert.Nil(t, v)

	// Synthetic: an unquoted version keeps its text, so 2.10 does not
	// become 2.1.
	v, err = decodeRequiresAnsible([]byte("requires_ansible: 2.10\n"))
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.Equal(t, "2.10", *v)

	// Synthetic: malformed.
	_, err = decodeRequiresAnsible([]byte("requires_ansible: [\n"))
	assert.Error(t, err)
}

func TestLoadRequiresAnsible(t *testing.T) {
	root := t.TempDir()
	v, err := loadRequiresAnsible(root)
	require.NoError(t, err)
	assert.Nil(t, v, "absent meta/runtime.yml")

	writeFile(t, root, "meta/runtime.yaml", "requires_ansible: '>=2.16.0'\n")
	v, err = loadRequiresAnsible(root)
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.Equal(t, ">=2.16.0", *v)

	path := writeFile(t, root, "meta/runtime.yml", "requires_ansible: [\n")
	_, err = loadRequiresAnsible(root)
	require.Error(t, err)
	assert.Contains(t, err.Error(), path)
}
