// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/mqlr/lrcore"
)

func writeFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		full := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, []byte(content), 0o600))
	}
}

// Synthetic: a peer "os" with one resource, and a provider "scanner" that
// hands that resource out and declares the peer in its config.
const (
	peerLR = `option provider = "go.mondoo.com/mql/providers/os"
option go_package = "go.mondoo.com/mql/providers/os/resources"

// File on the system
file {
  // Location of the file
  path string
}
`
	peerVersions = "file 9.0.0\nfile.path 9.0.0\n"

	scannerLR = `import os

option provider = "go.mondoo.com/mql/providers/scanner"
option go_package = "example.com/providers/scanner/resources"

// Scanner match
scanner.match {
  // Matched file
  file() os.file
}
`
	scannerConfig = `package config

import "go.mondoo.com/mql/providers-sdk/v1/plugin"

var Config = plugin.Provider{
	Name: "scanner",
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/os", Name: "os", MinVersion: "13.0.0"},
	},
}
`
	scannerConfigWithoutRequires = `package config

import "go.mondoo.com/mql/providers-sdk/v1/plugin"

var Config = plugin.Provider{Name: "scanner"}
`
)

func peerDrift(t *testing.T, lrFile string, providersRoot string) []lrcore.Reconciliation {
	t.Helper()
	ast, err := lrcore.ResolveWithRoot(lrFile, providersRoot, os.ReadFile)
	require.NoError(t, err)
	return reportPeerDeps(lrFile, providersRoot, ast)
}

func TestReportPeerDeps(t *testing.T) {
	peer := map[string]string{
		"os/resources/os.lr":          peerLR,
		"os/resources/os.lr.versions": peerVersions,
	}

	t.Run("a provider below the providers root", func(t *testing.T) {
		root := t.TempDir()
		writeFiles(t, root, peer)
		writeFiles(t, root, map[string]string{
			"scanner/resources/scanner.lr": scannerLR,
			"scanner/config/config.go":     scannerConfig,
		})
		assert.Empty(t, peerDrift(t, filepath.Join(root, "scanner/resources/scanner.lr"), ""))
	})

	t.Run("a provider outside the providers root reads its own config", func(t *testing.T) {
		root, elsewhere := t.TempDir(), t.TempDir()
		writeFiles(t, root, peer)
		writeFiles(t, elsewhere, map[string]string{
			"scanner/resources/scanner.lr": scannerLR,
			"scanner/config/config.go":     scannerConfig,
		})
		assert.Empty(t, peerDrift(t, filepath.Join(elsewhere, "scanner/resources/scanner.lr"), root))
	})

	t.Run("a config of the same name below the providers root is not the provider's", func(t *testing.T) {
		root, elsewhere := t.TempDir(), t.TempDir()
		writeFiles(t, root, peer)
		writeFiles(t, root, map[string]string{"scanner/config/config.go": scannerConfig})
		writeFiles(t, elsewhere, map[string]string{
			"scanner/resources/scanner.lr": scannerLR,
			"scanner/config/config.go":     scannerConfigWithoutRequires,
		})
		drift := peerDrift(t, filepath.Join(elsewhere, "scanner/resources/scanner.lr"), root)
		require.Len(t, drift, 1)
		assert.Equal(t, "os", drift[0].Peer)
		assert.Equal(t, lrcore.DepCreate, drift[0].Action)
	})

	t.Run("an undeclared peer is drift", func(t *testing.T) {
		root := t.TempDir()
		writeFiles(t, root, peer)
		writeFiles(t, root, map[string]string{
			"scanner/resources/scanner.lr": scannerLR,
			"scanner/config/config.go":     scannerConfigWithoutRequires,
		})
		drift := peerDrift(t, filepath.Join(root, "scanner/resources/scanner.lr"), "")
		require.Len(t, drift, 1)
		assert.Equal(t, lrcore.DepCreate, drift[0].Action)
	})
}
