// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cargotoml

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/sbom"
)

func TestCargoTomlExtractor(t *testing.T) {
	f, err := os.Open("./testdata/simple.Cargo.toml")
	require.NoError(t, err)
	defer f.Close()

	info, err := (&Extractor{}).Parse(f, "path/to/Cargo.toml")
	require.NoError(t, err)

	// Root project
	root := info.Root()
	require.NotNil(t, root)
	assert.Equal(t, "myproject", root.Name)
	assert.Equal(t, "0.1.0", root.Version)
	assert.Equal(t, "pkg:cargo/myproject@0.1.0", root.Purl)
	assert.Equal(t, []*sbom.Evidence{{Type: sbom.EvidenceType_EVIDENCE_TYPE_FILE, Value: "path/to/Cargo.toml"}}, root.EvidenceList)

	// Direct = [dependencies] + [build-dependencies] (excludes dev)
	direct := info.Direct()
	assert.Equal(t, 4, len(direct)) // serde, tokio, log + cc

	assert.NotNil(t, direct.Find("serde"))
	// "1.0" is the requirement ^1.0, not an installed version: it is kept for
	// reference, with no purl or CPE a scanner could match advisories against.
	assert.Equal(t, "1.0", direct.Find("serde").Version)
	assert.Empty(t, direct.Find("serde").Purl)
	assert.Empty(t, direct.Find("serde").Cpes)

	assert.NotNil(t, direct.Find("tokio"))
	assert.Equal(t, "1.32", direct.Find("tokio").Version)
	assert.Empty(t, direct.Find("tokio").Purl)
	assert.Empty(t, direct.Find("tokio").Cpes)

	assert.NotNil(t, direct.Find("cc"))
	assert.Equal(t, "1.0", direct.Find("cc").Version)

	// Dev deps should NOT be in direct
	assert.Nil(t, direct.Find("criterion"))

	// Transitive = all declared deps (direct + dev + build)
	transitive := info.Transitive()
	assert.Equal(t, 6, len(transitive)) // serde, tokio, log, criterion, mockall, cc

	assert.NotNil(t, transitive.Find("criterion"))
	assert.Equal(t, "0.5", transitive.Find("criterion").Version)

	assert.NotNil(t, transitive.Find("mockall"))
	assert.Equal(t, "0.11", transitive.Find("mockall").Version)

	// [dev-dependencies] is development scope; [dependencies] and
	// [build-dependencies] are production. All of them are declared by the
	// crate itself.
	assert.Equal(t, languages.PackageScopeProd, transitive.Find("serde").Scope)
	assert.Equal(t, languages.PackageScopeProd, transitive.Find("cc").Scope)
	assert.Equal(t, languages.PackageScopeDev, transitive.Find("criterion").Scope)
	assert.Equal(t, languages.PackageScopeDev, transitive.Find("mockall").Scope)
	for _, p := range transitive {
		assert.Equal(t, languages.DirectFlag(true), p.Direct, p.Name)
	}
}

// A Cargo.toml states version requirements. Only `=x.y.z` names one release, so
// only that gets a purl; every other requirement is reported without one.
func TestCargoTomlRequirementIsNotAnInstalledVersion(t *testing.T) {
	f, err := os.Open("./testdata/exact-requirements.Cargo.toml")
	require.NoError(t, err)
	defer f.Close()

	info, err := (&Extractor{}).Parse(f, "path/to/Cargo.toml")
	require.NoError(t, err)

	all := info.Transitive()
	require.Len(t, all, 5)

	// `=4.5.20` pins exactly one release.
	builder := all.Find("clap_builder")
	require.NotNil(t, builder)
	assert.Equal(t, "4.5.20", builder.Version)
	assert.Equal(t, "pkg:cargo/clap_builder@4.5.20", builder.Purl)
	assert.NotEmpty(t, builder.Cpes)

	derive := all.Find("clap_derive")
	require.NotNil(t, derive)
	assert.Equal(t, "4.5.18", derive.Version)
	assert.Equal(t, "pkg:cargo/clap_derive@4.5.18", derive.Purl)

	// A bare version is a caret requirement, even with all three parts:
	// "1.0.91" accepts any 1.x.y from 1.0.91 on.
	for name, requirement := range map[string]string{
		"trybuild":    "1.0.91",
		"rustversion": "1.0.15",
		"trycmd":      "0.15.3",
	} {
		pkg := all.Find(name)
		require.NotNil(t, pkg, name)
		assert.Equal(t, requirement, pkg.Version, name)
		assert.Empty(t, pkg.Purl, name)
		assert.Empty(t, pkg.Cpes, name)
	}
}

func TestExactVersion(t *testing.T) {
	// Requirement syntax from the Cargo reference, "Specifying Dependencies";
	// versions from the fixtures in testdata.
	exact := map[string]string{
		"=4.5.20":  "4.5.20",
		"= 4.5.20": "4.5.20",
	}
	for requirement, version := range exact {
		got, ok := exactVersion(requirement)
		assert.True(t, ok, requirement)
		assert.Equal(t, version, got, requirement)
	}

	for _, requirement := range []string{
		"",                // git, path or workspace dependency
		"1.0",             // caret
		"1.0.91",          // caret
		"^1.0.91",         //
		"~1.0.91",         //
		"1.*",             //
		">=1.0.91",        //
		"=1.0",            // every 1.0.x
		"=1",              // every 1.x.y
		">=1.0.15, <1.32", // several comparators
	} {
		_, ok := exactVersion(requirement)
		assert.False(t, ok, requirement)
	}
}
