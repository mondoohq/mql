// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUpdate(t *testing.T) {
	// The committed version file, so that a change of its format fails here.
	committed, err := os.ReadFile("../../trustedroot.gen.go")
	require.NoError(t, err)

	run := func(t *testing.T, fetch fetchFunc) (string, string, error) {
		dir := t.TempDir()
		rootPath, versionPath := filepath.Join(dir, "root.json"), filepath.Join(dir, "version.go")
		require.NoError(t, os.WriteFile(rootPath, []byte("old"), 0o600))
		require.NoError(t, os.WriteFile(versionPath, committed, 0o600))
		_, err := update(context.Background(), rootPath, versionPath, fetch)
		root, readErr := os.ReadFile(rootPath)
		require.NoError(t, readErr)
		version, readErr := os.ReadFile(versionPath)
		require.NoError(t, readErr)
		return string(root), string(version), err
	}

	t.Run("a new root changes both files", func(t *testing.T) {
		root, version, err := run(t, func(_ context.Context, minVersion int64) ([]byte, int64, error) {
			assert.Positive(t, minVersion)
			return []byte("new"), 4711, nil
		})
		require.NoError(t, err)
		assert.Equal(t, "new", root)
		m := versionRe.FindStringSubmatch(version)
		require.NotNil(t, m, "the next run has to find the version again")
		assert.Equal(t, "4711", m[1])
	})

	t.Run("the same root changes nothing, even with a new version", func(t *testing.T) {
		root, version, err := run(t, func(context.Context, int64) ([]byte, int64, error) {
			return []byte("old"), 4711, nil
		})
		require.NoError(t, err)
		assert.Equal(t, "old", root)
		assert.Equal(t, string(committed), version)
	})

	t.Run("a failed fetch changes nothing", func(t *testing.T) {
		root, version, err := run(t, func(context.Context, int64) ([]byte, int64, error) {
			return nil, 0, errors.New("unreachable")
		})
		require.Error(t, err)
		assert.Equal(t, "old", root)
		assert.Equal(t, string(committed), version)
	})
}
