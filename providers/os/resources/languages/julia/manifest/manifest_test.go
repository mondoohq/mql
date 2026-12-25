// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package manifest

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseManifestV2(t *testing.T) {
	f, err := os.Open("testdata/Manifest_v2.toml")
	require.NoError(t, err)
	defer f.Close()

	extractor := &Extractor{}
	bom, err := extractor.Parse(f, "testdata/Manifest_v2.toml")
	require.NoError(t, err)

	pkgs := bom.Transitive()
	require.Len(t, pkgs, 4)

	byName := map[string]string{}
	for _, p := range pkgs {
		byName[p.Name] = p.Version
	}

	assert.Equal(t, "1.10.1", byName["HTTP"])
	assert.Equal(t, "0.21.4", byName["JSON"])
	assert.Equal(t, "1.6.1", byName["DataFrames"])
	assert.Equal(t, "1.40.1", byName["Plots"])

	http := pkgs.Find("HTTP")
	require.NotNil(t, http)
	// The uuid is the one the manifest records for HTTP.
	assert.Equal(t, "pkg:julia/HTTP@1.10.1?uuid=cd3eb016-35fb-5094-929b-558a96fad6f3", http.Purl)
	assert.Len(t, http.EvidenceList, 1)
}

func TestParseManifestV1(t *testing.T) {
	f, err := os.Open("testdata/Manifest_v1.toml")
	require.NoError(t, err)
	defer f.Close()

	extractor := &Extractor{}
	bom, err := extractor.Parse(f, "testdata/Manifest_v1.toml")
	require.NoError(t, err)

	pkgs := bom.Transitive()
	// Dates has no version, so should be skipped
	require.Len(t, pkgs, 2)

	byName := map[string]string{}
	for _, p := range pkgs {
		byName[p.Name] = p.Version
	}

	assert.Equal(t, "1.10.1", byName["HTTP"])
	assert.Equal(t, "0.21.4", byName["JSON"])

	json := pkgs.Find("JSON")
	require.NotNil(t, json)
	assert.Equal(t, "pkg:julia/JSON@0.21.4?uuid=682c06a0-de6a-54ab-a142-c8b1cf79cde6", json.Purl)
}

// Synthetic: a manifest entry with a version and no uuid; no real manifest
// showed this. The package is kept, without a purl, because a julia purl is
// only valid with its uuid qualifier.
func TestParseManifestWithoutUUID(t *testing.T) {
	for name, content := range map[string]string{
		"v2": "julia_version = \"1.9.0\"\nmanifest_format = \"2.0\"\n\n[[deps.HTTP]]\nversion = \"1.10.1\"\n",
		"v1": "[[HTTP]]\nversion = \"1.10.1\"\n",
	} {
		t.Run(name, func(t *testing.T) {
			bom, err := (&Extractor{}).Parse(strings.NewReader(content), "Manifest.toml")
			require.NoError(t, err)

			pkg := bom.Transitive().Find("HTTP")
			require.NotNil(t, pkg)
			assert.Equal(t, "1.10.1", pkg.Version)
			assert.Empty(t, pkg.Purl)
		})
	}
}
