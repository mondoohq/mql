// Copyright Mondoo, Inc. 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"strings"
	"testing"

	packageurl "github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

// devenvRootsOutput is what nixDevenvRootsCommand prints on a host with two
// devenv projects: a header naming the project and the account that built its
// shell, then the directories of that shell's closure. The projects are listed
// in the order of their GC root's hash, not their path.
var devenvRootsOutput = strings.Join([]string{
	"devenv\tbob\t/Users/bob/src/web app",
	"/nix/store/4p8rm1xz0q6vdbw3s0pmyxy1ws0ylhk7-nodejs-slim-24.21.0",
	"/nix/store/7vxa8s3bc6fj2x8iz8rj2xjsdpyzvbdl-nodejs-slim-24.21.0-npm",
	"/nix/store/pnfqc3xvk68sfni9n3j511h1syb26rmy-openssl-3.5.9",
	"/nix/store/f6fxhxlvw22nbak8mp95c5y76knzyfih-devenv-shell",
	"devenv\talice\t/Users/alice/src/api",
	"warning: you do not have Internet access",
	"/nix/store/0a3g4rbwmjdk1i7yxh5j8sd62q53p3z2-awscli2-2.35.11",
	"/nix/store/0a3g4rbwmjdk1i7yxh5j8sd62q53p3z3-awscli2-2.35.11-dist",
	"/nix/store/pnfqc3xvk68sfni9n3j511h1syb26rmy-openssl-3.5.9",
	"/nix/store/0cgz329sw6ig4l8sxphvzb7ahlw8nyzg-devenv-profile",
}, "\n") + "\n"

func TestParseNixDevenvRoots(t *testing.T) {
	pkgs, err := ParseNixDevenvRoots(strings.NewReader(devenvRootsOutput))
	require.NoError(t, err)

	byName := map[string][]Package{}
	for _, p := range pkgs {
		byName[p.Name] = append(byName[p.Name], p)
	}

	// The shell and profile derivations devenv builds carry no version and
	// are not packages.
	assert.NotContains(t, byName, "devenv-shell")
	assert.NotContains(t, byName, "devenv-profile")
	// The warning line is not a store path.
	assert.Len(t, pkgs, 3, "packages: %v", byName)

	t.Run("a package belongs to the account that built the shell", func(t *testing.T) {
		require.Len(t, byName["awscli2"], 1, "awscli2 and its dist output are one package")
		p := byName["awscli2"][0]
		assert.Equal(t, "2.35.11", p.Version)
		assert.Equal(t, NixPkgFormat, p.Format)
		assert.Equal(t, InstallScopeUser, p.InstallScope)
		assert.Equal(t, "alice", p.InstallUser)

		purl, err := packageurl.FromString(p.PUrl)
		require.NoError(t, err)
		assert.Equal(t, packageurl.TypeNix, purl.Type)
		assert.Equal(t, "awscli2", purl.Name)
		assert.Equal(t, "2.35.11", purl.Version)
		q := purl.Qualifiers.Map()
		assert.Equal(t, "user", q[PurlQualifierInstallScope])
		assert.Equal(t, "/Users/alice/src/api", q[PurlQualifierDevenvRoot])
	})

	t.Run("a project path may contain spaces", func(t *testing.T) {
		require.Len(t, byName["nodejs-slim"], 1, "nodejs-slim and its npm output are one package")
		p := byName["nodejs-slim"][0]
		assert.Equal(t, "bob", p.InstallUser)
		purl, err := packageurl.FromString(p.PUrl)
		require.NoError(t, err)
		assert.Equal(t, "/Users/bob/src/web app", purl.Qualifiers.Map()[PurlQualifierDevenvRoot])
	})

	t.Run("a package in two projects is reported once, for the first project by path", func(t *testing.T) {
		require.Len(t, byName["openssl"], 1)
		p := byName["openssl"][0]
		assert.Equal(t, "alice", p.InstallUser)
		purl, err := packageurl.FromString(p.PUrl)
		require.NoError(t, err)
		assert.Equal(t, "/Users/alice/src/api", purl.Qualifiers.Map()[PurlQualifierDevenvRoot])
	})
}

// A store path printed before any project header cannot be attributed to a
// project, so it is not reported.
func TestParseNixDevenvRootsIgnoresPathsOutsideAProject(t *testing.T) {
	input := strings.Join([]string{
		"/nix/store/pnfqc3xvk68sfni9n3j511h1syb26rmy-openssl-3.5.9",
		"devenv\talice\t/Users/alice/src/api",
		"/nix/store/0a3g4rbwmjdk1i7yxh5j8sd62q53p3z2-awscli2-2.35.11",
	}, "\n")

	pkgs, err := ParseNixDevenvRoots(strings.NewReader(input))
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	assert.Equal(t, "awscli2", pkgs[0].Name)
}

// The account is read from the owner of the project's shell link. When the
// host could not say, the package is still the user's, of an unknown user.
func TestParseNixDevenvRootsWithoutOwner(t *testing.T) {
	input := "devenv\t\t/srv/project\n" +
		"/nix/store/0a3g4rbwmjdk1i7yxh5j8sd62q53p3z2-awscli2-2.35.11\n"

	pkgs, err := ParseNixDevenvRoots(strings.NewReader(input))
	require.NoError(t, err)
	require.Len(t, pkgs, 1)
	assert.Equal(t, InstallScopeUser, pkgs[0].InstallScope)
	assert.Empty(t, pkgs[0].InstallUser)
}

func TestNixPkgManagerListIncludesDevenv(t *testing.T) {
	platform := &inventory.Platform{Name: "macos", Version: "26.5", Arch: "arm64", Family: []string{"darwin", "bsd", "unix", "os"}}

	conn, err := mock.New(0, &inventory.Asset{Platform: platform}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			nixosCurrentSystem: {Path: nixosCurrentSystem, StatData: mock.FileInfo{IsDir: true}},
		},
		Commands: map[string]*mock.Command{
			nixSystemClosureCommand: {Stdout: strings.Join([]string{
				"/nix/store/c03p3mkaz3wxhhdj6xswmrf2cldqlc93-darwin-system-26.11.bb0b90d",
				"/nix/store/pnfqc3xvk68sfni9n3j511h1syb26rmy-openssl-3.5.9",
				"/nix/store/61685rbaxmpigwi3z23i33sv3jyfl70q-coreutils-9.11",
			}, "\n")},
			"nix-env --query --installed --json": {Stdout: "{}"},
			nixDevenvRootsCommand:                {Stdout: devenvRootsOutput},
		},
	}))
	require.NoError(t, err)

	pm := &NixPkgManager{conn: conn, platform: platform}
	pkgs, err := pm.List()
	require.NoError(t, err)

	byName := map[string][]Package{}
	for _, p := range pkgs {
		byName[p.Name] = append(byName[p.Name], p)
	}

	// The system's own packages are machine-wide, as before.
	require.Len(t, byName["coreutils"], 1)
	assert.Empty(t, byName["coreutils"][0].InstallScope)

	// A devenv package the system does not have is the user's.
	require.Len(t, byName["awscli2"], 1)
	assert.Equal(t, InstallScopeUser, byName["awscli2"][0].InstallScope)
	assert.Equal(t, "alice", byName["awscli2"][0].InstallUser)

	// The system already has openssl 3.5.9, so a devenv shell that uses the
	// same build does not make it a per-user package.
	require.Len(t, byName["openssl"], 1)
	assert.Empty(t, byName["openssl"][0].InstallScope)
	assert.Equal(t, "pkg:nix/openssl@3.5.9", byName["openssl"][0].PUrl)
}
