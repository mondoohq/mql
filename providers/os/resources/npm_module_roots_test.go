// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"path/filepath"
	"strconv"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsNodeModuleRootPath(t *testing.T) {
	for _, p := range []string{
		"/usr/share/nodejs",
		"/usr/share/nodejs/",
		"/usr/lib/nodejs",
		"/usr/lib/x86_64-linux-gnu/nodejs",
		"/usr/lib/*/nodejs",
		"/usr/lib/node_modules",
		"/usr/lib/node_modules_24",
		"/srv/app/node_modules",
	} {
		assert.True(t, isNodeModuleRootPath(p), p)
	}
	for _, p := range []string{
		"/usr/lib",
		"/usr/local/lib",
		"/srv/nodejs",
		"/usr/share/nodejs/npm",
		"/srv/app",
		"/srv/app/package.json",
	} {
		assert.False(t, isNodeModuleRootPath(p), p)
	}
}

func TestDeclaresBundledDependencies(t *testing.T) {
	// Measured: dhi.io/node:22-debian13-dev, 2026-12-14; npm's list trimmed,
	// corepack's manifest has no bundleDependencies
	assert.True(t, declaresBundledDependencies([]byte(`{"name":"npm","version":"11.21.3","bundleDependencies":["@npmcli/arborist","tar"]}`)))
	assert.False(t, declaresBundledDependencies([]byte(`{"name":"corepack","version":"0.37.0"}`)))
	// Synthetic: the other spellings package.json allows; no target showed these
	assert.True(t, declaresBundledDependencies([]byte(`{"bundledDependencies":["tar"]}`)))
	assert.True(t, declaresBundledDependencies([]byte(`{"bundleDependencies":true}`)))
	assert.False(t, declaresBundledDependencies([]byte(`{"bundleDependencies":false}`)))
	assert.False(t, declaresBundledDependencies([]byte(`{"bundleDependencies":[]}`)))
	assert.False(t, declaresBundledDependencies([]byte(`not json`)))
}

// Synthetic: no target showed these; hidden entries and files beside the
// packages, a directory without a package.json, and a chain deeper than the
// bound. Fails if hidden entries or files are read as packages, if a scope
// directory is not entered, or if the depth bound is dropped.
func TestNestedNodeModulePackages(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	write := func(p, content string) {
		require.NoError(t, afero.WriteFile(mockFS, p, []byte(content), 0o644))
	}
	write("/g/node_modules/tool/package.json", `{"name":"tool","version":"1.0.0"}`)
	write("/g/node_modules/tool/node_modules/.package-lock.json", `{}`)
	write("/g/node_modules/tool/node_modules/.bin/package.json", `{"name":"bin","version":"0.0.0"}`)
	write("/g/node_modules/tool/node_modules/README", "")
	write("/g/node_modules/tool/node_modules/@scope/a/package.json", `{"name":"@scope/a","version":"2.0.0"}`)
	write("/g/node_modules/tool/node_modules/@scope/a/node_modules/b/package.json", `{"name":"b","version":"3.0.0"}`)
	require.NoError(t, mockFS.MkdirAll("/g/node_modules/tool/node_modules/no-manifest/node_modules/c", 0o755))
	write("/g/node_modules/tool/node_modules/no-manifest/node_modules/c/package.json", `{"name":"c","version":"4.0.0"}`)

	var got []string
	for _, pkg := range nestedNodeModulePackages(mockFS, "/g/node_modules/tool") {
		got = append(got, pkg.manifestPath)
	}
	assert.ElementsMatch(t, []string{
		"/g/node_modules/tool/node_modules/@scope/a/package.json",
		"/g/node_modules/tool/node_modules/@scope/a/node_modules/b/package.json",
	}, got)

	// a chain of packages, each nested in the one before
	dir := "/deep"
	for i := range maxNestedNodeModulesDepth + 5 {
		dir = filepath.Join(dir, "node_modules", "p"+strconv.Itoa(i))
		write(filepath.Join(dir, "package.json"), `{"name":"p`+strconv.Itoa(i)+`","version":"1.0.0"}`)
	}
	assert.Len(t, nestedNodeModulePackages(mockFS, "/deep"), maxNestedNodeModulesDepth)
}
