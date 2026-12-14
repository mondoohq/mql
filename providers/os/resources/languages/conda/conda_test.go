// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package conda

import (
	"os"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseCondaMeta(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewOsFs()}
	pkgs, fps := ParseCondaMeta(afs, "testdata/conda-meta")
	require.Len(t, pkgs, 3)
	require.NotEmpty(t, fps)

	byName := map[string]string{}
	for _, p := range pkgs {
		byName[p.Name] = p.Version
	}

	assert.Equal(t, "1.26.4", byName["numpy"])
	assert.Equal(t, "2.2.1", byName["pandas"])
	assert.Equal(t, "3.12.2", byName["python"])

	// Check PURL with channel normalization
	for _, p := range pkgs {
		if p.Name == "numpy" {
			assert.Equal(t, "pkg:conda/pkgs/main/numpy@1.26.4", p.Purl)
		}
	}
}

func TestParseEnvironmentYml(t *testing.T) {
	f, err := os.Open("testdata/environment.yml")
	require.NoError(t, err)
	defer f.Close()

	pkgs, err := ParseEnvironmentYml(f, "testdata/environment.yml")
	require.NoError(t, err)
	// Should have 4 conda deps (pip sub-section is skipped)
	require.Len(t, pkgs, 4)

	byName := map[string]string{}
	for _, p := range pkgs {
		byName[p.Name] = p.Version
	}

	assert.Equal(t, "1.26.4", byName["numpy"])
	assert.Equal(t, "2.2.1", byName["pandas"])
	assert.Equal(t, "1.4.0", byName["scikit-learn"])
	assert.Equal(t, "3.12.2", byName["python"])
}

func TestParseEnvironmentYmlMatchSpecs(t *testing.T) {
	// The environment.yml from the issue report (seen on SLES 12 SP5 to 16.0).
	// Measured: SUSE BCI 15.6 container, 2026-12-04: this file scanned with
	// conda.packages(path:) returned numpy 1.26.4 and empty versions for
	// pandas, python and pip, the values asserted below.
	const envYml = `name: demo
channels:
  - conda-forge
dependencies:
  - numpy=1.26.4
  - pandas>=2.0
  - python=3.11
  - pip
  - pip:
    - requests==2.31.0
`
	pkgs, err := ParseEnvironmentYml(strings.NewReader(envYml), "/app/environment.yml")
	require.NoError(t, err)

	got := map[string]string{}
	var names []string
	for _, p := range pkgs {
		got[p.Name] = p.Version
		names = append(names, p.Name)
	}
	// The pip: sub-list stays skipped; the bare pip dependency is a conda package.
	assert.Equal(t, []string{"numpy", "pandas", "python", "pip"}, names)
	assert.Equal(t, "1.26.4", got["numpy"])
	// A range is not an installed version.
	assert.Equal(t, "", got["pandas"])
	// =3.11 matches the whole 3.11 series (3.11.*), so no single version.
	assert.Equal(t, "", got["python"])
	assert.Equal(t, "", got["pip"])
	assert.NotContains(t, got, "requests")
	assert.Equal(t, "pkg:conda/pandas", pkgs[1].Purl)
}

func TestParseCondaDep(t *testing.T) {
	tests := []struct {
		input   string
		name    string
		version string
	}{
		// Synthetic: exact pins, with and without build strings.
		{"numpy=1.26.4=py312h5b0bcb5_0", "numpy", "1.26.4"},
		{"numpy=1.26.4=py311h64a7726_0", "numpy", "1.26.4"},
		{"pandas=2.2.1", "pandas", "2.2.1"},
		{"python", "python", ""},
		{"scikit-learn=1.4.0", "scikit-learn", "1.4.0"},
		{"numpy==1.26.4", "numpy", "1.26.4"},
		{"numpy==1.26", "numpy", "1.26"},
		{"numpy 1.26.4", "numpy", "1.26.4"},
		{"numpy 1.26.4 py311h64a7726_0", "numpy", "1.26.4"},
		{"numpy  1.26", "numpy", "1.26"},
		{"python_abi=3.11.0=4_cp311", "python_abi", "3.11.0"},
		{"ruamel.yaml=0.18.6", "ruamel.yaml", "0.18.6"},

		// Synthetic: release series (fuzzy match) and wildcards.
		{"python=3.11", "python", ""},
		{"numpy=1.26", "numpy", ""},
		{"tzdata=2024a", "tzdata", ""},
		{"numpy=1.26.*", "numpy", ""},
		{"numpy=1.26.4*", "numpy", ""},
		{"numpy 1.26.*", "numpy", ""},
		{"numpy==1.26.*", "numpy", ""},
		{"numpy=1.11.2=*nomkl*", "numpy", "1.11.2"},

		// Synthetic: each comparison operator.
		{"pandas>=2.0", "pandas", ""},
		{"pandas>2.0", "pandas", ""},
		{"scipy<1.12", "scipy", ""},
		{"scipy<=1.12", "scipy", ""},
		{"numpy!=1.26.4", "numpy", ""},
		{"numpy~=1.26.4", "numpy", ""},
		{"numpy >=1.8,<2", "numpy", ""},
		{"numpy>=1.8,<2", "numpy", ""},
		{"numpy=1.11.1|1.11.3", "numpy", ""},
		{"numpy 1.11.1|1.11.3", "numpy", ""},
		{"numpy==1.26.4,<2", "numpy", ""},

		// Synthetic: channel prefixes.
		{"conda-forge::numpy", "numpy", ""},
		{"conda-forge::numpy=1.26.4", "numpy", "1.26.4"},
		{"conda-forge/linux-64::numpy==1.26.4", "numpy", "1.26.4"},
		{"conda-forge::pandas>=2.0", "pandas", ""},

		// Synthetic: bracket specs.
		{"numpy[version='>=1.7']", "numpy", ""},
		{"numpy[version='1.26.4']", "numpy", "1.26.4"},
		{`numpy[build=py311h64a7726_0, version="1.26.4"]`, "numpy", "1.26.4"},
		{"numpy[build=py311h64a7726_0]", "numpy", ""},
		{"numpy=1.26.4[build=py311h64a7726_0]", "numpy", "1.26.4"},
		{"conda-forge::numpy[version='1.26.*']", "numpy", ""},

		// Synthetic: whitespace.
		{"  numpy=1.26.4  ", "numpy", "1.26.4"},
		{"\tnumpy\t1.26.4", "numpy", "1.26.4"},

		// Synthetic: malformed lines.
		{"", "", ""},
		{"   ", "", ""},
		{">=1.0", "", ""},
		{"=1.26.4", "", ""},
		{"conda-forge::", "", ""},
		{"numpy=", "numpy", ""},
		{"numpy==", "numpy", ""},
		{"numpy[version='1.26.4'", "numpy", ""},
		{"numpy[version='1.26.4]", "numpy", ""},
		{"numpy@1.26.4", "numpy", ""},
	}
	for _, tt := range tests {
		name, version := parseCondaDep(tt.input)
		assert.Equal(t, tt.name, name, "parseCondaDep(%q) name", tt.input)
		assert.Equal(t, tt.version, version, "parseCondaDep(%q) version", tt.input)
	}
}

func TestNormalizeChannel(t *testing.T) {
	assert.Equal(t, "pkgs/main", normalizeChannel("https://repo.anaconda.com/pkgs/main"))
	assert.Equal(t, "conda-forge", normalizeChannel("https://conda.anaconda.org/conda-forge"))
	assert.Equal(t, "", normalizeChannel(""))
	assert.Equal(t, "custom-channel", normalizeChannel("custom-channel"))
}

func TestNewPackageUrl(t *testing.T) {
	assert.Equal(t, "pkg:conda/pkgs/main/numpy@1.26.4", NewPackageUrl("numpy", "1.26.4", "https://repo.anaconda.com/pkgs/main"))
	assert.Equal(t, "pkg:conda/numpy@1.26.4", NewPackageUrl("numpy", "1.26.4", ""))
	assert.Equal(t, "", NewPackageUrl("", "1.0", ""))
}
