// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/bicep/connection"
)

// parseNameFromPath used to call filepath.Abs(name) — i.e. on the
// "." sentinel instead of the original path argument — so the asset
// name read "Bicep file .". The fix passes `file` to Abs so the
// directory basename is recovered.
func TestParseNameFromPath_DotResolvesToBasename(t *testing.T) {
	dir := t.TempDir()
	cwd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(cwd) })

	require.NoError(t, os.Chdir(dir))
	got := parseNameFromPath(".")
	// On macOS, t.TempDir() can live under /var/folders/... which is a
	// symlink to /private/var/...; resolve both before comparing.
	expected, _ := filepath.EvalSymlinks(dir)
	gotExpected := "directory " + filepath.Base(expected)
	assert.Equal(t, gotExpected, got, "bare `.` should resolve to the directory basename")
}

func TestParseNameFromPath_FileStripsExtension(t *testing.T) {
	dir := t.TempDir()
	bicepFile := filepath.Join(dir, "main.bicep")
	require.NoError(t, os.WriteFile(bicepFile, []byte("// empty"), 0o644))

	assert.Equal(t, "main", parseNameFromPath(bicepFile))
}

func TestParseNameFromPath_MissingFileFallsBack(t *testing.T) {
	assert.Equal(t, "doesnotexist", parseNameFromPath("/no/such/path/doesnotexist.bicep"))
}

const armTemplate = `{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "resources": []
}`

// detectFor connects to path and runs detect on an asset whose name is preset
// to name ("" for none).
func detectFor(t *testing.T, path, name string) *inventory.Asset {
	t.Helper()
	asset := &inventory.Asset{
		Name:        name,
		Connections: []*inventory.Config{{Type: "bicep", Options: map[string]string{"path": path}}},
	}
	conn, err := connection.NewBicepConnection(0, asset, asset.Connections[0])
	require.NoError(t, err)
	require.NoError(t, (&Service{}).detect(asset, conn))
	return asset
}

// Synthetic: the name from --asset-name or an inventory is kept.
func TestDetectKeepsPresetAssetName(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.bicep"), []byte("param x string\n"), 0o644))

	assert.Equal(t, "my-infra", detectFor(t, dir, "my-infra").Name)
	assert.Equal(t, "Bicep file main", detectFor(t, filepath.Join(dir, "main.bicep"), "").Name)
}

// Synthetic: an asset holding only ARM template JSON is named as an ARM
// template, not a Bicep file.
func TestDetectNamesARMOnlyAsset(t *testing.T) {
	dir := t.TempDir()
	tmpl := filepath.Join(dir, "azuredeploy.json")
	require.NoError(t, os.WriteFile(tmpl, []byte(armTemplate), 0o644))

	assert.Equal(t, "ARM template azuredeploy", detectFor(t, tmpl, "").Name)
	assert.Equal(t, "ARM template directory "+filepath.Base(dir), detectFor(t, dir, "").Name)

	// A directory with Bicep source next to the template is a Bicep asset.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.bicep"), []byte("param x string\n"), 0o644))
	assert.Equal(t, "Bicep file directory "+filepath.Base(dir), detectFor(t, dir, "").Name)
}
