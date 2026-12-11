// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeExecutionEnvironment(t *testing.T) {
	t.Run("v3 with inline dependencies", func(t *testing.T) {
		// Real-world: ansible/awx-ee execution-environment.yml (devel),
		// fetched 2026-12-10. Writes python, system and galaxy inline as
		// multi-line strings.
		data, err := os.ReadFile("testdata/awx-ee-execution-environment.yml")
		require.NoError(t, err)
		ee, err := decodeExecutionEnvironment(data)
		require.NoError(t, err)
		assert.Equal(t, 3, ee.Version)
		assert.Equal(t, "quay.io/centos/centos:stream9", ee.BaseImage)
		assert.Equal(t, "ansible-core<2.19", ee.AnsibleCore)
		assert.Equal(t, "ansible-runner", ee.AnsibleRunner)

		assert.Equal(t, "", ee.PythonRequirementsFile)
		require.Len(t, ee.PythonRequirements, 14)
		assert.Equal(t, "git+https://github.com/ansible/awx.git@devel#subdirectory=awxkit", ee.PythonRequirements[0])
		assert.Equal(t, "receptorctl", ee.PythonRequirements[13])

		assert.Equal(t, "", ee.SystemRequirementsFile)
		require.Len(t, ee.SystemRequirements, 18)
		assert.Equal(t, "git-core [platform:rpm]", ee.SystemRequirements[0])

		assert.Equal(t, "", ee.GalaxyRequirementsFile)
		galaxy, ok := ee.GalaxyRequirements.(map[string]any)
		require.True(t, ok, "inline galaxy requirements decode to a mapping")
		collections, ok := galaxy["collections"].([]any)
		require.True(t, ok)
		assert.Len(t, collections, 13)
	})

	t.Run("v3 docs example", func(t *testing.T) {
		// Synthetic: dependency shapes from the ansible-builder 3 definition
		// docs (file references for galaxy and system, an inline python
		// list); no target showed this file.
		ee, err := decodeExecutionEnvironment([]byte(`version: 3
build_arg_defaults:
  ANSIBLE_GALAXY_CLI_COLLECTION_OPTS: '--pre'
dependencies:
  ansible_core:
    package_pip: ansible-core==2.14.4
  ansible_runner:
    package_pip: ansible-runner
  galaxy: requirements.yml
  python:
    - six
    - psutil
  system: bindep.txt
images:
  base_image:
    name: docker.io/redhat/ubi9:latest
`))
		require.NoError(t, err)
		assert.Equal(t, "docker.io/redhat/ubi9:latest", ee.BaseImage)
		assert.Equal(t, "ansible-core==2.14.4", ee.AnsibleCore)
		assert.Equal(t, "requirements.yml", ee.GalaxyRequirementsFile)
		assert.Nil(t, ee.GalaxyRequirements)
		assert.Equal(t, "", ee.PythonRequirementsFile)
		assert.Equal(t, []string{"six", "psutil"}, ee.PythonRequirements)
		assert.Equal(t, "bindep.txt", ee.SystemRequirementsFile)
		assert.Nil(t, ee.SystemRequirements)
	})

	t.Run("v1 docs example", func(t *testing.T) {
		// Synthetic: the version 1 example of the ansible-builder 1.2
		// definition docs. Version 1 names the base image in
		// build_arg_defaults and has no ansible_core or ansible_runner.
		ee, err := decodeExecutionEnvironment([]byte(`---
version: 1

build_arg_defaults:
  EE_BASE_IMAGE: 'quay.io/ansible/ansible-runner:latest'

ansible_config: 'ansible.cfg'

dependencies:
  galaxy: requirements.yml
  python: requirements.txt
  system: bindep.txt

additional_build_steps:
  prepend: |
    RUN whoami
    RUN cat /etc/os-release
  append:
    - RUN echo This is a post-install command!
    - RUN ls -la /etc
`))
		require.NoError(t, err)
		assert.Equal(t, 1, ee.Version)
		assert.Equal(t, "quay.io/ansible/ansible-runner:latest", ee.BaseImage)
		assert.Equal(t, "", ee.AnsibleCore)
		assert.Equal(t, "requirements.yml", ee.GalaxyRequirementsFile)
		assert.Equal(t, "requirements.txt", ee.PythonRequirementsFile)
		assert.Equal(t, "bindep.txt", ee.SystemRequirementsFile)
	})

	t.Run("no version", func(t *testing.T) {
		// Synthetic: ansible-builder treats a file without a version as
		// version 1.
		ee, err := decodeExecutionEnvironment([]byte("dependencies:\n  python: requirements.txt\n"))
		require.NoError(t, err)
		assert.Equal(t, 1, ee.Version)
		assert.Equal(t, "", ee.BaseImage)
	})

	t.Run("v2 base image wins over build arg", func(t *testing.T) {
		// Synthetic: ansible-builder overwrites EE_BASE_IMAGE with
		// images.base_image.name from version 2 on.
		ee, err := decodeExecutionEnvironment([]byte("version: '2'\nbuild_arg_defaults:\n  EE_BASE_IMAGE: old:1\nimages:\n  base_image:\n    name: registry.example.com/ee:2\n"))
		require.NoError(t, err)
		assert.Equal(t, 2, ee.Version)
		assert.Equal(t, "registry.example.com/ee:2", ee.BaseImage)
	})

	t.Run("malformed", func(t *testing.T) {
		// Synthetic.
		_, err := decodeExecutionEnvironment([]byte("version: three\n"))
		assert.Error(t, err)
		_, err = decodeExecutionEnvironment([]byte("- version: 3\n"))
		assert.Error(t, err)
		_, err = decodeExecutionEnvironment([]byte("version: 3\ndependencies:\n  galaxy: |\n    collections: [\n    x\n"))
		assert.Error(t, err, "inline galaxy requirements that do not parse")
	})
}

func TestLoadExecutionEnvironment(t *testing.T) {
	root := t.TempDir()
	ee, err := loadExecutionEnvironment(root)
	require.NoError(t, err)
	assert.Nil(t, ee, "absent definition")

	path := writeFile(t, root, "execution-environment.yaml", "version: 3\nimages:\n  base_image:\n    name: quay.io/fedora/fedora:40\n")
	ee, err = loadExecutionEnvironment(root)
	require.NoError(t, err)
	require.NotNil(t, ee)
	assert.Equal(t, path, ee.Path)
	assert.Equal(t, "quay.io/fedora/fedora:40", ee.BaseImage)

	path = writeFile(t, root, "execution-environment.yml", "version: [\n")
	_, err = loadExecutionEnvironment(root)
	require.Error(t, err)
	assert.Contains(t, err.Error(), path)
}

func TestDecodeNavigator(t *testing.T) {
	boolPtr := func(b bool) *bool { return &b }
	cases := []struct {
		name    string
		data    string
		image   string
		enabled *bool
		policy  string
	}{
		{
			// Real-world: ansible/workshops ansible-navigator.yml, fetched 2026-12-10.
			name:    "workshops",
			data:    "---\nansible-navigator:\n  execution-environment:\n    image: quay.io/acme_corp/workshop_ee:latest\n    enabled: true\n    container-engine: auto\n    pull:\n      policy: tag\n    environment-variables:\n      pass:\n        - AWS_ACCESS_KEY_ID\n",
			image:   "quay.io/acme_corp/workshop_ee:latest",
			enabled: boolPtr(true),
			policy:  "tag",
		},
		{
			// Real-world: ansible/product-demos ansible-navigator.yml,
			// fetched 2026-12-10 (environment variables trimmed). Sets no
			// enabled and no pull policy.
			name:  "product-demos",
			data:  "# https://ansible.readthedocs.io/projects/navigator/\n---\nansible-navigator:\n  ansible-runner:\n    artifact-dir: navigator-output/runner/\n  execution-environment:\n    container-engine: podman\n    image: quay.io/ansible-product-demos/apd-ee-26:latest\n  logging:\n    level: info\n...\n",
			image: "quay.io/ansible-product-demos/apd-ee-26:latest",
		},
		{
			// Real-world: oravirt/ansible-oracle ansible-navigator.yml,
			// fetched 2026-12-10. Turns execution environments off.
			name:    "ansible-oracle",
			data:    "---\nansible-navigator:\n  execution-environment:\n    enabled: false\n    environment-variables:\n      set:\n        ANSIBLE_CONFIG: ansible.cfg\n  mode: stdout\n",
			enabled: boolPtr(false),
		},
		{
			// Synthetic: the ansible-navigator 1.x pull-policy key and a
			// YAML 1.1 boolean, which yaml.v3 leaves as a string.
			name:    "legacy pull-policy",
			data:    "ansible-navigator:\n  execution-environment:\n    enabled: no\n    pull-policy: missing\n",
			enabled: boolPtr(false),
			policy:  "missing",
		},
		{
			// Synthetic: a JSON settings file.
			name:    "json",
			data:    `{"ansible-navigator": {"execution-environment": {"enabled": true, "image": "ee:1", "pull": {"policy": "always"}}}}`,
			image:   "ee:1",
			enabled: boolPtr(true),
			policy:  "always",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nav, err := decodeNavigator([]byte(tc.data))
			require.NoError(t, err)
			assert.Equal(t, tc.image, nav.ExecutionEnvironmentImage)
			assert.Equal(t, tc.enabled, nav.ExecutionEnvironmentEnabled)
			assert.Equal(t, tc.policy, nav.PullPolicy)
		})
	}

	// Synthetic: malformed.
	_, err := decodeNavigator([]byte("ansible-navigator: [\n"))
	assert.Error(t, err)
	_, err = decodeNavigator([]byte("ansible-navigator:\n  execution-environment:\n    image: {a: b}\n"))
	assert.Error(t, err, "image must be a string")
}

func TestLoadNavigator(t *testing.T) {
	root := t.TempDir()
	nav, err := loadNavigator(root)
	require.NoError(t, err)
	assert.Nil(t, nav, "absent settings file")

	path := writeFile(t, root, "ansible-navigator.json", `{"ansible-navigator": {"execution-environment": {"image": "ee:1"}}}`)
	nav, err = loadNavigator(root)
	require.NoError(t, err)
	require.NotNil(t, nav)
	assert.Equal(t, path, nav.Path)

	path = writeFile(t, root, "ansible-navigator.yml", "ansible-navigator: [\n")
	_, err = loadNavigator(root)
	require.Error(t, err)
	assert.Contains(t, err.Error(), path)
}

func TestFileOrList(t *testing.T) {
	// Synthetic: inline strings drop blank lines and comments.
	file, list := fileOrList("six\n\n# pinned below\npsutil==5.9.0\n")
	assert.Equal(t, "", file)
	assert.Equal(t, []string{"six", "psutil==5.9.0"}, list)

	file, list = fileOrList("requirements.txt")
	assert.Equal(t, "requirements.txt", file)
	assert.Nil(t, list)

	file, list = fileOrList(nil)
	assert.Equal(t, "", file)
	assert.Nil(t, list)
}
