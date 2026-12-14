// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package pnpmlock

import (
	"os"
	"strings"
	"testing"

	"github.com/package-url/packageurl-go"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseV5(t *testing.T) {
	f, err := os.Open("testdata/v5.yaml")
	require.NoError(t, err)
	defer f.Close()

	e := &Extractor{}
	bom, err := e.Parse(f, "testdata/v5.yaml")
	require.NoError(t, err)

	assert.Nil(t, bom.Root())
	assert.Nil(t, bom.Direct())

	pkgs := bom.Transitive()
	assert.Len(t, pkgs, 4)

	express := pkgs.Find("express")
	require.NotNil(t, express)
	assert.Equal(t, "4.18.2", express.Version)
	assert.Equal(t, "pkg:npm/express@4.18.2", express.Purl)
	// dependency edges resolve to the depended-on packages' purls
	assert.Equal(t, []string{"pkg:npm/accepts@1.3.8", "pkg:npm/body-parser@1.20.1"}, express.DependsOn)
	// a prod (non-dev) package
	assert.Equal(t, "prod", express.Scope)

	typesNode := pkgs.Find("@types/node")
	require.NotNil(t, typesNode)
	assert.Equal(t, "20.10.0", typesNode.Version)
	assert.Equal(t, "pkg:npm/%40types/node@20.10.0", typesNode.Purl)
	// dev: true in the lockfile → dev scope
	assert.Equal(t, "dev", typesNode.Scope)
}

func TestParseV9(t *testing.T) {
	f, err := os.Open("testdata/v9.yaml")
	require.NoError(t, err)
	defer f.Close()

	e := &Extractor{}
	bom, err := e.Parse(f, "testdata/v9.yaml")
	require.NoError(t, err)

	pkgs := bom.Transitive()
	assert.Len(t, pkgs, 4)

	express := pkgs.Find("express")
	require.NotNil(t, express)
	assert.Equal(t, "4.18.2", express.Version)

	typesNode := pkgs.Find("@types/node")
	require.NotNil(t, typesNode)
	assert.Equal(t, "20.10.0", typesNode.Version)
}

func TestParseV6(t *testing.T) {
	f, err := os.Open("testdata/v6.yaml")
	require.NoError(t, err)
	defer f.Close()

	e := &Extractor{}
	bom, err := e.Parse(f, "testdata/v6.yaml")
	require.NoError(t, err)

	pkgs := bom.Transitive()
	assert.Len(t, pkgs, 3)

	scopedPkg := pkgs.Find("@scope/utils")
	require.NotNil(t, scopedPkg)
	assert.Equal(t, "2.0.0", scopedPkg.Version)
}

func TestParsePnpmV5Key(t *testing.T) {
	tests := []struct {
		key     string
		name    string
		version string
		ok      bool
	}{
		{"/express/4.18.2", "express", "4.18.2", true},
		{"/@types/node/20.10.0", "@types/node", "20.10.0", true},
		{"/pkg/1.0.0_peer@2.0.0", "pkg", "1.0.0", true},
		{"/pkg/1.0.0(react@18.0.0)", "pkg", "1.0.0", true},
		{"", "", "", false},
		{"/", "", "", false},
	}

	for _, tt := range tests {
		name, ver, ok := parsePnpmV5Key(tt.key)
		assert.Equal(t, tt.ok, ok, "key: %s", tt.key)
		if ok {
			assert.Equal(t, tt.name, name, "key: %s", tt.key)
			assert.Equal(t, tt.version, ver, "key: %s", tt.key)
		}
	}
}

func TestParsePnpmV6Key(t *testing.T) {
	tests := []struct {
		key     string
		name    string
		version string
		ok      bool
	}{
		{"/express@4.18.2", "express", "4.18.2", true},
		{"/@scope/utils@2.0.0", "@scope/utils", "2.0.0", true},
		{"/react-dom@18.2.0(react@18.2.0)", "react-dom", "18.2.0", true},
		{"", "", "", false},
		{"/", "", "", false},
	}

	for _, tt := range tests {
		name, ver, ok := parsePnpmV6Key(tt.key)
		assert.Equal(t, tt.ok, ok, "key: %s", tt.key)
		if ok {
			assert.Equal(t, tt.name, name, "key: %s", tt.key)
			assert.Equal(t, tt.version, ver, "key: %s", tt.key)
		}
	}
}

func TestParseV5Tarball(t *testing.T) {
	f, err := os.Open("testdata/v5-tarball.yaml")
	require.NoError(t, err)
	defer f.Close()

	e := &Extractor{}
	bom, err := e.Parse(f, "testdata/v5-tarball.yaml")
	require.NoError(t, err)

	pkgs := bom.Transitive()
	assert.Len(t, pkgs, 2)

	// Tarball/git package with explicit name/version fields and unparseable key.
	scopedPkg := pkgs.Find("@my-scope/my-package")
	require.NotNil(t, scopedPkg)
	assert.Equal(t, "1.0.0", scopedPkg.Version)
}

func TestName(t *testing.T) {
	e := &Extractor{}
	assert.Equal(t, "pnpmlock", e.Name())
}

// TestParseEnvironmentDocument reads a pnpm 10 lockfile that opens with an
// environment document. Decoding only the first document read pnpm's own
// binaries and none of the project's dependencies.
func TestParseEnvironmentDocument(t *testing.T) {
	// Measured: n8n a2dc875f pnpm-lock.yaml (49,592 lines), 2026-12-10,
	// reduced to the environment document's first two packages and the
	// lockfile document's first importer entry and first two packages.
	f, err := os.Open("testdata/v9-environment.yaml")
	require.NoError(t, err)
	defer f.Close()

	bom, err := (&Extractor{}).Parse(f, "testdata/v9-environment.yaml")
	require.NoError(t, err)
	pkgs := bom.Transitive()

	names := []string{}
	for _, p := range pkgs {
		names = append(names, p.Name)
	}
	assert.ElementsMatch(t, []string{"@1password/connect", "@aashutoshrathi/word-wrap"}, names,
		"the lockfile document's packages, and none of pnpm's own")

	connect := pkgs.Find("@1password/connect")
	require.NotNil(t, connect)
	assert.Equal(t, "1.4.2", connect.Version)
	assert.Equal(t, "pkg:npm/%401password/connect@1.4.2", connect.Purl)
}

// TestParseConfigDependencies covers an environment document that declares
// configDependencies: they are installed and run at install time, so they are
// inventoried, as dev.
func TestParseConfigDependencies(t *testing.T) {
	// Synthetic: the shape pnpm 10 writes for a configDependencies entry; the
	// measured lockfile declares none.
	lock := `---
lockfileVersion: '9.0'
importers:
  .:
    configDependencies:
      '@pnpm/plugin-example':
        specifier: 1.0.0
        version: 1.0.0+sha512-abc
    packageManagerDependencies:
      pnpm:
        specifier: 10.0.0
        version: 10.0.0
packages:
  pnpm@10.0.0:
    resolution: {integrity: sha512-pnpm==}
---
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      left-pad:
        specifier: ^1.3.0
        version: 1.3.0
packages:
  left-pad@1.3.0:
    resolution: {integrity: sha512-leftpad==}
`
	bom, err := (&Extractor{}).Parse(strings.NewReader(lock), "pnpm-lock.yaml")
	require.NoError(t, err)
	pkgs := bom.Transitive()
	require.Len(t, pkgs, 2)
	assert.Nil(t, pkgs.Find("pnpm"))

	plugin := pkgs.Find("@pnpm/plugin-example")
	require.NotNil(t, plugin)
	assert.Equal(t, "1.0.0", plugin.Version)
	assert.Equal(t, "dev", plugin.Scope)
}

// TestParseMalformedSecondDocument: an error in any document fails the file.
// Returning the first document alone is the half-read this guards against.
func TestParseMalformedSecondDocument(t *testing.T) {
	// Synthetic: no target showed a broken second document.
	lock := "lockfileVersion: '9.0'\npackages:\n  a@1.0.0: {}\n---\npackages: [unclosed\n"
	_, err := (&Extractor{}).Parse(strings.NewReader(lock), "pnpm-lock.yaml")
	assert.Error(t, err)
}

// TestParseGitURLKeys reads git dependencies, whose keys hold a URL where the
// version would be. Splitting at the last "@" made the name
// "a@git+ssh://git" and wrote it into an npm purl with an empty name.
func TestParseGitURLKeys(t *testing.T) {
	// Measured: bun 299bb1ca, test/cli/install/migration/pnpm/
	// v9-git-urls-and-orphan/pnpm-lock.yaml (MIT), copied with the
	// TOKEN:x-oauth-basic userinfo shortened to TOKEN, which a secret scanner
	// does not read as a credential.
	f, err := os.Open("testdata/v9-git-urls.yaml")
	require.NoError(t, err)
	defer f.Close()

	bom, err := (&Extractor{}).Parse(f, "testdata/v9-git-urls.yaml")
	require.NoError(t, err)
	pkgs := bom.Transitive()
	require.Len(t, pkgs, 3)

	a := pkgs.Find("a")
	require.NotNil(t, a)
	assert.Equal(t, "1.0.0", a.Version)
	assert.Equal(t, "pkg:npm/a@1.0.0?vcs_url=git%2Bssh:%2F%2Fexample.com:2222%2Forg%2Fa.git%40aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", a.Purl)

	b := pkgs.Find("b")
	require.NotNil(t, b)
	assert.Equal(t, "1.0.0", b.Version)
	assert.NotContains(t, b.Purl, "TOKEN", "the token never reaches the purl")
	assert.Contains(t, b.Purl, "github.com%2Ffoo%2Fbar.git%40bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")

	orphan := pkgs.Find("orphan")
	require.NotNil(t, orphan)
	assert.Equal(t, "pkg:npm/orphan@1.0.0", orphan.Purl)

	for _, p := range pkgs {
		_, err := packageurl.FromString(p.Purl)
		assert.NoError(t, err, p.Purl)
	}
}

// TestParseVersionlessGitAndTarball reads git and tarball packages whose
// package.json states no version, so their lockfile entry has none. They were
// dropped from the inventory; they are kept by name, and the purl's vcs_url or
// download_url says which commit or archive they are.
func TestParseVersionlessGitAndTarball(t *testing.T) {
	// Synthetic: the shape pnpm 9 writes for git, GitHub shorthand and tarball
	// dependencies when the package.json has no version field.
	f, err := os.Open("testdata/v9-versionless.yaml")
	require.NoError(t, err)
	defer f.Close()

	bom, err := (&Extractor{}).Parse(f, "testdata/v9-versionless.yaml")
	require.NoError(t, err)
	pkgs := bom.Transitive()
	require.Len(t, pkgs, 6)

	tests := []struct {
		name string
		purl string
	}{
		// Direct dependencies of the importer.
		{"git-https", "pkg:npm/git-https?vcs_url=git%2Bhttps:%2F%2Fgithub.com%2Fexample%2Fgit-https.git%401111111111111111111111111111111111111111"},
		{"git-ssh", "pkg:npm/git-ssh?vcs_url=git%2Bssh:%2F%2Fexample.com%2Fexample%2Fgit-ssh.git%402222222222222222222222222222222222222222"},
		{"shorthand", "pkg:npm/shorthand?download_url=https:%2F%2Fcodeload.github.com%2Fexample%2Fshorthand%2Ftar.gz%2F3333333333333333333333333333333333333333"},
		{"tarball", "pkg:npm/tarball?download_url=https:%2F%2Fexample.com%2Ftarball.tgz"},
		// A transitive dependency, reached only through consumer.
		{"helper", "pkg:npm/helper?vcs_url=git%2Bhttps:%2F%2Fgithub.com%2Fexample%2Fhelper.git%404444444444444444444444444444444444444444"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := pkgs.Find(tt.name)
			require.NotNil(t, p)
			assert.Empty(t, p.Version)
			assert.Equal(t, tt.purl, p.Purl)
			assert.Empty(t, p.Cpes, "a CPE without a version would match every release")
			_, err := packageurl.FromString(p.Purl)
			assert.NoError(t, err)
		})
	}

	consumer := pkgs.Find("consumer")
	require.NotNil(t, consumer)
	assert.Equal(t, "pkg:npm/consumer@1.0.0", consumer.Purl)
	assert.NotEmpty(t, consumer.Cpes)
}

// TestParseVersionlessRegistryPackage: an entry with neither a version nor a
// location to name it by is still left out.
func TestParseVersionlessRegistryPackage(t *testing.T) {
	// Synthetic: a malformed key no pnpm version writes.
	lock := "lockfileVersion: '9.0'\npackages:\n  broken: {}\n  ok@1.0.0:\n    resolution: {integrity: sha512-ok==}\n"
	bom, err := (&Extractor{}).Parse(strings.NewReader(lock), "pnpm-lock.yaml")
	require.NoError(t, err)
	pkgs := bom.Transitive()
	require.Len(t, pkgs, 1)
	assert.Equal(t, "ok", pkgs[0].Name)
}
