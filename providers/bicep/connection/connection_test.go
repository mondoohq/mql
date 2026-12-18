// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func newTestConnection(t *testing.T, path string) (*BicepConnection, error) {
	t.Helper()
	asset := &inventory.Asset{
		Connections: []*inventory.Config{
			{
				Type:    "bicep",
				Options: map[string]string{"path": path},
			},
		},
	}
	return NewBicepConnection(0, asset, asset.Connections[0])
}

func TestDiscoverBicepParamFilesInDirectory(t *testing.T) {
	dir := filepath.Join("..", "resources", "testdata", "paramfiles")
	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)

	// The directory holds both a .bicep and a .bicepparam file; each must land
	// in its own bucket. A .bicepparam ends in "param", not ".bicep", so the
	// .bicep walker never picks it up.
	require.Len(t, conn.BicepParamFiles(), 1)
	assert.True(t, filepath.Base(conn.BicepParamFiles()[0].Path) == "prod.bicepparam")
	assert.Contains(t, conn.BicepParamFiles()[0].Content, "using './main.bicep'")

	require.Len(t, conn.BicepFiles(), 1)
	assert.Equal(t, "main.bicep", filepath.Base(conn.BicepFiles()[0].Path))
}

func TestDiscoverSingleBicepParamFile(t *testing.T) {
	path := filepath.Join("..", "resources", "testdata", "paramfiles", "prod.bicepparam")
	conn, err := newTestConnection(t, path)
	require.NoError(t, err)

	require.Len(t, conn.BicepParamFiles(), 1)
	assert.Equal(t, "prod.bicepparam", conn.BicepParamFiles()[0].Path)
	assert.Empty(t, conn.BicepFiles())
}

// writeFile writes content at dir/rel, creating parent directories.
func writeFile(t *testing.T, dir, rel, content string) string {
	t.Helper()
	path := filepath.Join(dir, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
	return path
}

const insecureStorageTemplate = `{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "resources": [
    {
      "type": "Microsoft.Storage/storageAccounts",
      "apiVersion": "2023-01-01",
      "name": "stinsecure",
      "location": "eastus",
      "properties": { "supportsHttpsTrafficOnly": false }
    }
  ]
}`

// F1: an ARM template in a subdirectory must be discovered. `.bicep` files are
// already found recursively, so a template under `infra/` going missing makes
// every ARM policy pass vacuously.
func TestDiscoverARMTemplateInSubdirectory(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.bicep", "param location string = 'eastus'\n")
	writeFile(t, dir, "infra/azuredeploy.json", insecureStorageTemplate)

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)

	require.NotNil(t, conn.ARMTemplate(), "template under infra/ must be discovered")
	require.Len(t, conn.ARMTemplates(), 1)
	assert.Equal(t, "infra/azuredeploy.json", conn.ARMTemplates()[0].Path)
}

// F1: discovery must not be limited to four hardcoded filenames.
func TestDiscoverARMTemplateWithNonStandardName(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.bicep", "param location string = 'eastus'\n")
	writeFile(t, dir, "arm/storage.prod.json", insecureStorageTemplate)

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)

	require.Len(t, conn.ARMTemplates(), 1)
	assert.Equal(t, "storage.prod.json", filepath.Base(conn.ARMTemplates()[0].Path))
}

// F1: every ARM template in the tree must be kept, each carrying its own path.
func TestDiscoverMultipleARMTemplates(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "azuredeploy.json", insecureStorageTemplate)
	writeFile(t, dir, "modules/network.json", insecureStorageTemplate)
	writeFile(t, dir, "modules/deploy.json", insecureStorageTemplate)

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)

	tmpls := conn.ARMTemplates()
	require.Len(t, tmpls, 3)
	// Deterministic, path-sorted order.
	bases := []string{
		filepath.Base(tmpls[0].Path),
		filepath.Base(tmpls[1].Path),
		filepath.Base(tmpls[2].Path),
	}
	assert.Equal(t, []string{"azuredeploy.json", "deploy.json", "network.json"}, bases)
}

// F1: a directory holding only an ARM template must connect. It previously
// failed with "no .bicep, .bicepparam, or ARM template JSON files found"
// whenever the template was not one of the four hardcoded root filenames.
func TestConnectARMTemplateOnlyDirectory(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "arm/deploy.json", insecureStorageTemplate)

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)
	require.NotNil(t, conn.ARMTemplate())
}

// F1: unrelated JSON in the tree must not be mistaken for an ARM template.
func TestNonTemplateJSONIsIgnored(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.bicep", "param location string = 'eastus'\n")
	writeFile(t, dir, "package.json", `{"name":"x","version":"1.0.0"}`)
	writeFile(t, dir, "broken.json", `{ this is not json `)

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)
	assert.Empty(t, conn.ARMTemplates())
	assert.Nil(t, conn.ARMTemplate())
}

const symbolicNameTemplate = `{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "languageVersion": "2.0",
  "contentVersion": "1.0.0.0",
  "resources": {
    "storageAccount": {
      "type": "Microsoft.Storage/storageAccounts",
      "apiVersion": "2023-01-01",
      "name": "stsymbolic",
      "location": "eastus",
      "properties": { "supportsHttpsTrafficOnly": false }
    },
    "appService": {
      "type": "Microsoft.Web/sites",
      "apiVersion": "2023-01-01",
      "name": "app-symbolic",
      "location": "eastus"
    }
  }
}`

// F2: `bicep build` emits languageVersion 2.0 templates whose `resources` is a
// JSON object keyed by symbolic name. Rejecting them wholesale skipped the
// entire template.
func TestLoadSymbolicNameTemplate(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.json", symbolicNameTemplate)

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)

	tmpl := conn.ARMTemplate()
	require.NotNil(t, tmpl, "a languageVersion 2.0 template must load")

	list := tmpl.ResourceList()
	require.Len(t, list, 2)
	// Symbolic-name order is deterministic (key-sorted).
	assert.Equal(t, "appService", list[0].SymbolicName)
	assert.Equal(t, "storageAccount", list[1].SymbolicName)
}

// F2: the classic array form must keep working, with an empty symbolic name.
func TestLoadArrayFormTemplate(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "azuredeploy.json", insecureStorageTemplate)

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)

	list := conn.ARMTemplate().ResourceList()
	require.Len(t, list, 1)
	assert.Empty(t, list[0].SymbolicName)
}

// F7: one unreadable directory must not abort the whole scan. The file-read
// path three lines below already logs and continues.
func TestUnreadableDirectoryDoesNotAbortScan(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	dir := t.TempDir()
	writeFile(t, dir, "main.bicep", "param location string = 'eastus'\n")
	writeFile(t, dir, "sub/other.bicep", "param x string = 'y'\n")
	writeFile(t, dir, "azuredeploy.json", insecureStorageTemplate)

	locked := filepath.Join(dir, "locked")
	require.NoError(t, os.MkdirAll(locked, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(locked, "hidden.bicep"), []byte("param z string = 'q'\n"), 0o644))
	require.NoError(t, os.Chmod(locked, 0o000))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err, "an unreadable subdirectory must not make the asset unscannable")

	// The readable files are still found; only the locked subtree is skipped.
	require.Len(t, conn.BicepFiles(), 2)
	require.NotNil(t, conn.ARMTemplate())
}

// Synthetic: file paths are relative to the scanned directory, so a scan of a
// temporary clone reports the same paths every time.
func TestDirectoryScanPathsAreRelativeToRoot(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.bicep", "param location string = 'eastus'\n")
	writeFile(t, dir, "modules/storage.bicep", "param name string\n")
	writeFile(t, dir, "env/prod.bicepparam", "using '../main.bicep'\n")
	writeFile(t, dir, "arm/deploy.json", insecureStorageTemplate)

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)

	var bicepPaths []string
	for _, f := range conn.BicepFiles() {
		bicepPaths = append(bicepPaths, f.Path)
	}
	assert.ElementsMatch(t, []string{"main.bicep", "modules/storage.bicep"}, bicepPaths)
	require.Len(t, conn.BicepParamFiles(), 1)
	assert.Equal(t, "env/prod.bicepparam", conn.BicepParamFiles()[0].Path)
	require.Len(t, conn.ARMTemplates(), 1)
	assert.Equal(t, "arm/deploy.json", conn.ARMTemplates()[0].Path)
}

// Synthetic: a single file is reported by its base name, not the path given
// on the command line.
func TestSingleFileScanPathIsBaseName(t *testing.T) {
	dir := t.TempDir()
	bicep := writeFile(t, dir, "infra/main.bicep", "param location string = 'eastus'\n")
	conn, err := newTestConnection(t, bicep)
	require.NoError(t, err)
	require.Len(t, conn.BicepFiles(), 1)
	assert.Equal(t, "main.bicep", conn.BicepFiles()[0].Path)

	tmpl := writeFile(t, dir, "infra/azuredeploy.json", insecureStorageTemplate)
	conn, err = newTestConnection(t, tmpl)
	require.NoError(t, err)
	require.Len(t, conn.ARMTemplates(), 1)
	assert.Equal(t, "azuredeploy.json", conn.ARMTemplates()[0].Path)
}

// Synthetic: version control metadata and package dependency trees are not
// part of the project, even when they hold Bicep or ARM files.
func TestWalkSkipsVCSAndDependencyDirs(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.bicep", "param location string = 'eastus'\n")
	writeFile(t, dir, ".git/objects/stale.bicep", "param x string\n")
	writeFile(t, dir, "node_modules/pkg/templates/vendor.bicep", "param y string\n")
	writeFile(t, dir, "node_modules/pkg/azuredeploy.json", insecureStorageTemplate)
	writeFile(t, dir, "node_modules/pkg/prod.bicepparam", "using 'vendor.bicep'\n")

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)

	require.Len(t, conn.BicepFiles(), 1)
	assert.Equal(t, "main.bicep", conn.BicepFiles()[0].Path)
	assert.Empty(t, conn.BicepParamFiles())
	assert.Empty(t, conn.ARMTemplates())
}

// Synthetic: scanning a directory that is itself named like a skipped one
// still scans it.
func TestWalkScansRootNamedLikeSkippedDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node_modules")
	writeFile(t, dir, "main.bicep", "param location string = 'eastus'\n")

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)
	require.Len(t, conn.BicepFiles(), 1)
}

// Synthetic: a template compiled by `bicep build` next to its source stays in
// the template list; it is the compiled view of that file.
func TestCompiledTemplateNextToSourceIsKept(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "main.bicep", "param location string = 'eastus'\n")
	writeFile(t, dir, "main.json", symbolicNameTemplate)

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)
	require.Len(t, conn.BicepFiles(), 1)
	require.Len(t, conn.ARMTemplates(), 1)
	assert.Equal(t, "main.json", conn.ARMTemplates()[0].Path)
}

// Synthetic: the schema URLs are the ones Microsoft documents for templates at
// each deployment scope and for parameter files; no scanned repo supplied them.
func TestIsDeploymentTemplateSchema(t *testing.T) {
	for _, schema := range []string{
		"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
		"https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#",
		"https://schema.management.azure.com/schemas/2019-08-01/managementGroupDeploymentTemplate.json#",
		"https://schema.management.azure.com/schemas/2019-08-01/tenantDeploymentTemplate.json#",
	} {
		assert.True(t, isDeploymentTemplateSchema(schema), schema)
	}
	for _, schema := range []string{
		"https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
		"https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentParameters.json#",
		"",
	} {
		assert.False(t, isDeploymentTemplateSchema(schema), schema)
	}
}

// Synthetic: a subscription-scope template in a scanned tree is discovered,
// and a parameter file next to it is not.
func TestDiscoverSubscriptionScopeTemplate(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "sub.json", `{
  "$schema": "https://schema.management.azure.com/schemas/2018-05-01/subscriptionDeploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "resources": [
    { "type": "Microsoft.Resources/resourceGroups", "apiVersion": "2022-09-01", "name": "rg-app", "location": "eastus" }
  ]
}`)
	writeFile(t, dir, "sub.parameters.json", `{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#",
  "contentVersion": "1.0.0.0",
  "parameters": {}
}`)

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)
	require.Len(t, conn.ARMTemplates(), 1)
	assert.Equal(t, "sub.json", conn.ARMTemplates()[0].Path)
}

func TestLoadBicepConfigFromScanRoot(t *testing.T) {
	// Synthetic: a project with a bicepconfig.json at its root.
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.bicep"), []byte("param p string\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "bicepconfig.json"), []byte("{ // c\n}"), 0o644))

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)
	require.NotNil(t, conn.BicepConfig())
	assert.Equal(t, "bicepconfig.json", conn.BicepConfig().Path)
	assert.Equal(t, "{ // c\n}", conn.BicepConfig().Content)
	// The config is not mistaken for an ARM template.
	assert.Empty(t, conn.ARMTemplates())

	// A single-file scan reads the config next to the file.
	conn, err = newTestConnection(t, filepath.Join(dir, "main.bicep"))
	require.NoError(t, err)
	require.NotNil(t, conn.BicepConfig())
}

func TestLoadBicepConfigAbsentOrNotRegular(t *testing.T) {
	// Synthetic: no config, a config in a subdirectory only, and a config
	// that is a symlink to a file outside the scanned tree.
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.bicep"), []byte("param p string\n"), 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "sub", "bicepconfig.json"), []byte("{}"), 0o644))

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)
	assert.Nil(t, conn.BicepConfig())

	outside := filepath.Join(t.TempDir(), "secret.json")
	require.NoError(t, os.WriteFile(outside, []byte("{}"), 0o644))
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, "bicepconfig.json")))
	conn, err = newTestConnection(t, dir)
	require.NoError(t, err)
	assert.Nil(t, conn.BicepConfig())
}

func TestStripJSONComments(t *testing.T) {
	// Synthetic: comment markers in and out of strings, escaped quotes, and an
	// unterminated block comment.
	cases := []struct{ in, want string }{
		{"{\"a\": 1} // c\n", "{\"a\": 1}     \n"},
		{"{/* x\ny */\"a\": 1}", "{    \n    \"a\": 1}"},
		{`{"a": "//not", "b": "/*not*/"}`, `{"a": "//not", "b": "/*not*/"}`},
		{`{"a": "q\"//"} //c`, `{"a": "q\"//"}    `},
		{"1 /* open", "1 /* open"},
		// Synthetic: a leading byte order mark is blanked, one elsewhere is not.
		{"\xEF\xBB\xBF{\"a\": 1}", "   {\"a\": 1}"},
		{"{\"a\": \"\xEF\xBB\xBF\"}", "{\"a\": \"\xEF\xBB\xBF\"}"},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, string(StripJSONComments([]byte(tc.in))), tc.in)
	}
}

func TestSourceFilesDropByteOrderMark(t *testing.T) {
	// Synthetic: files saved with a UTF-8 byte order mark; no target showed this.
	bom := "\xEF\xBB\xBF"
	dir := t.TempDir()
	writeFile(t, dir, "main.bicep", bom+"@secure()\nparam pw string\n")
	writeFile(t, dir, "prod.bicepparam", bom+"using './main.bicep'\n")
	writeFile(t, dir, "azuredeploy.json", bom+insecureStorageTemplate)

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)
	require.Len(t, conn.BicepFiles(), 1)
	assert.True(t, strings.HasPrefix(conn.BicepFiles()[0].Content, "@secure()"))
	require.Len(t, conn.BicepParamFiles(), 1)
	assert.True(t, strings.HasPrefix(conn.BicepParamFiles()[0].Content, "using"))
	require.Len(t, conn.ARMTemplates(), 1)

	single, err := newTestConnection(t, filepath.Join(dir, "main.bicep"))
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(single.BicepFiles()[0].Content, "@secure()"))

	singleJSON, err := newTestConnection(t, filepath.Join(dir, "azuredeploy.json"))
	require.NoError(t, err)
	require.NotNil(t, singleJSON.ARMTemplate())
}

func TestARMTemplateWithComments(t *testing.T) {
	// Synthetic: ARM templates allow `//` and `/* */` comments; no target showed this.
	dir := t.TempDir()
	writeFile(t, dir, "deploy.json", `// storage for the app
{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  /* version */
  "contentVersion": "1.0.0.0",
  "resources": [
    {
      "type": "Microsoft.Storage/storageAccounts", // the account
      "apiVersion": "2023-01-01",
      "name": "st//name"
    }
  ]
}`)
	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)
	require.Len(t, conn.ARMTemplates(), 1)
	res := conn.ARMTemplate().ResourceList()
	require.Len(t, res, 1)
	assert.Contains(t, string(res[0].Raw), `"st//name"`)
}

func TestWalkSymlinks(t *testing.T) {
	// Synthetic: symlinks in and out of the scanned tree; no target showed this.
	outsideDir := t.TempDir()
	outside := writeFile(t, outsideDir, "secret.bicep", "param leaked string\n")

	dir := t.TempDir()
	inside := writeFile(t, dir, "real/main.bicep", "param kept string\n")
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, "escape.bicep")))
	require.NoError(t, os.Symlink(inside, filepath.Join(dir, "alias.bicep")))

	conn, err := newTestConnection(t, dir)
	require.NoError(t, err)
	var paths []string
	for _, f := range conn.BicepFiles() {
		paths = append(paths, f.Path)
		assert.NotContains(t, f.Content, "leaked")
	}
	assert.ElementsMatch(t, []string{"alias.bicep", "real/main.bicep"}, paths)

	// A scan root that is itself a symlink to a directory is followed.
	link := filepath.Join(t.TempDir(), "linked")
	require.NoError(t, os.Symlink(filepath.Join(dir, "real"), link))
	conn, err = newTestConnection(t, link)
	require.NoError(t, err)
	require.Len(t, conn.BicepFiles(), 1)
	assert.Equal(t, "main.bicep", conn.BicepFiles()[0].Path)
}
