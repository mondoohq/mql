// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeLintConfig(t *testing.T) {
	t.Run("amazon.aws", func(t *testing.T) {
		// Real-world: ansible-collections/amazon.aws .ansible-lint (main),
		// fetched 2026-12-10, comments trimmed.
		cfg, err := decodeLintConfig([]byte(`---
profile: production

exclude_paths:
  - changelogs
  - docs
  - tests/integration
  - tests/sanity/ignore-*.txt # Ignore violations related to deprecated keys.
  - tests/unit
  - .ansible
  - .github
  - .tox
  - tests/output

skip_list:
  - name[missing]
  - yaml[line-length]
  - args[module]
  - run-once[task]
  - ignore-errors
  - sanity[cannot-ignore]
  - run-once[play]

warn_list:
  - no-log-password
`))
		require.NoError(t, err)
		require.NotNil(t, cfg.Profile)
		assert.Equal(t, "production", *cfg.Profile)
		assert.Equal(t, []string{"changelogs", "docs", "tests/integration", "tests/sanity/ignore-*.txt", "tests/unit", ".ansible", ".github", ".tox", "tests/output"}, cfg.ExcludePaths)
		assert.Equal(t, []string{"name[missing]", "yaml[line-length]", "args[module]", "run-once[task]", "ignore-errors", "sanity[cannot-ignore]", "run-once[play]"}, cfg.SkipList)
		assert.Equal(t, []string{"no-log-password"}, cfg.WarnList)
		assert.Nil(t, cfg.Offline)
	})

	t.Run("docs example head", func(t *testing.T) {
		// Synthetic: the ansible-lint configuring docs open with
		// `profile: null` and set `offline: true`.
		cfg, err := decodeLintConfig([]byte("---\n# .ansible-lint\n\nprofile: null # min, basic, moderate,safety, shared, production\noffline: true\n"))
		require.NoError(t, err)
		assert.Nil(t, cfg.Profile)
		require.NotNil(t, cfg.Offline)
		assert.True(t, *cfg.Offline)
		assert.Empty(t, cfg.SkipList)
	})

	t.Run("malformed", func(t *testing.T) {
		// Synthetic.
		_, err := decodeLintConfig([]byte("skip_list: [\n"))
		assert.Error(t, err)
		_, err = decodeLintConfig([]byte("- yaml\n"))
		assert.Error(t, err)
	})
}

func TestLoadLintConfig(t *testing.T) {
	root := t.TempDir()
	cfg, err := loadLintConfig(root)
	require.NoError(t, err)
	assert.Nil(t, cfg, "no configuration")

	// Synthetic: .ansible-lint.yml is found ahead of .config/ansible-lint.yml,
	// the order ansible-lint uses.
	writeFile(t, root, ".config/ansible-lint.yml", "profile: min\n")
	path := writeFile(t, root, ".ansible-lint.yml", "profile: safety\n")
	cfg, err = loadLintConfig(root)
	require.NoError(t, err)
	require.NotNil(t, cfg)
	assert.Equal(t, path, cfg.Path)
	assert.Equal(t, "safety", *cfg.Profile)
	assert.Equal(t, filepath.Join(root, ".ansible-lint.yml"), firstExisting(lintConfigPaths(root)...))

	path = writeFile(t, root, ".ansible-lint", "profile: [\n")
	_, err = loadLintConfig(root)
	require.Error(t, err)
	assert.Contains(t, err.Error(), path)
}
