// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package gomod

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/sbom"
)

func TestGoModRuntimeVersion(t *testing.T) {
	tests := []struct {
		name      string
		gomod     string
		version   string
		wantExact bool
		wantOK    bool
	}{
		{
			name:    "toolchain wins over go",
			gomod:   "module m\n\ngo 1.23.5\n\ntoolchain go1.23.6\n",
			version: "1.23.6", wantExact: true, wantOK: true,
		},
		{
			name:    "go directive alone is the declared minimum",
			gomod:   "module m\n\ngo 1.26.4\n",
			version: "1.26.4", wantOK: true,
		},
		{
			name:    "two-component go version",
			gomod:   "module m\n\ngo 1.21\n",
			version: "1.21", wantOK: true,
		},
		{
			// Before Go 1.21 the directive is a language marker, not a
			// toolchain selector.
			name:  "older than Go 1.21 reports nothing",
			gomod: "module m\n\ngo 1.20\n",
		},
		{
			name:  "no version directive",
			gomod: "module m\n\nrequire github.com/x/y v1.0.0\n",
		},
		{
			// `toolchain default` is valid and names no version.
			name:    "toolchain default falls through to go",
			gomod:   "module m\n\ngo 1.24.1\n\ntoolchain default\n",
			version: "1.24.1", wantOK: true,
		},
		{
			name:    "toolchain older than Go 1.21 falls through to go",
			gomod:   "module m\n\ngo 1.22.0\n\ntoolchain go1.20.1\n",
			version: "1.22.0", wantOK: true,
		},
		{
			name:    "release candidate is cut back to the release",
			gomod:   "module m\n\ngo 1.26rc1\n",
			version: "1.26", wantOK: true,
		},
		{
			name:    "pre-release with a dash is cut back to the release",
			gomod:   "module m\n\ngo 1.22.0\n\ntoolchain go1.26.0-rc.1\n",
			version: "1.26.0", wantExact: true, wantOK: true,
		},
		{
			name:    "beta is cut back to the release",
			gomod:   "module m\n\ngo 1.26beta2\n",
			version: "1.26", wantOK: true,
		},
		{
			name:  "malformed version is rejected",
			gomod: "module m\n\ngo not-a-version\n",
		},
		{
			name:  "a version that is not 1.x is rejected",
			gomod: "module m\n\ngo 2.0\n",
		},
		{
			name:  "four components are rejected",
			gomod: "module m\n\ngo 1.22.1.4\n",
		},
		{
			name:    "trailing comment is ignored",
			gomod:   "module m\n\ngo 1.25.0 // upgrade me\n",
			version: "1.25.0", wantOK: true,
		},
		{
			name:    "a require line naming golang.org is not a go directive",
			gomod:   "module m\n\ngo 1.22.0\n\nrequire (\n\tgolang.org/x/net v0.1.0\n)\n",
			version: "1.22.0", wantOK: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mod, err := parseGoMod(strings.NewReader(tt.gomod))
			require.NoError(t, err)

			version, exact, ok := mod.runtimeVersion()
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.version, version)
			assert.Equal(t, tt.wantExact, exact)

			runtime := mod.runtimePackages()
			if !tt.wantOK {
				assert.Empty(t, runtime)
				return
			}
			require.Len(t, runtime, 2)
			assert.Equal(t, "pkg:golang/stdlib@"+tt.version, runtime[0].Purl)
			assert.Equal(t, "pkg:golang/toolchain@"+tt.version, runtime[1].Purl)
		})
	}
}

func TestGoModExtractorRuntimePackages(t *testing.T) {
	f, err := os.Open("./testdata/with-toolchain.go.mod")
	require.NoError(t, err)
	defer f.Close()

	info, err := (&Extractor{}).Parse(f, "path/to/go.mod")
	require.NoError(t, err)

	evidence := []*sbom.Evidence{{Type: sbom.EvidenceType_EVIDENCE_TYPE_FILE, Value: "path/to/go.mod"}}

	// The toolchain directive pins 1.23.6; the go directive's 1.23.5 is only
	// the minimum. The version carries neither a `go` nor a `v` prefix.
	for _, pkgs := range []languages.Packages{info.Direct(), info.Transitive()} {
		require.Len(t, pkgs, 3)
		assert.Equal(t, "github.com/pkg/errors", pkgs[0].Name)
		assert.Equal(t, &languages.Package{
			Name:         "stdlib",
			Version:      "1.23.6",
			Purl:         "pkg:golang/stdlib@1.23.6",
			EvidenceList: evidence,
			Direct:       languages.DirectFlag(true),
		}, pkgs[1])
		assert.Equal(t, &languages.Package{
			Name:         "toolchain",
			Version:      "1.23.6",
			Purl:         "pkg:golang/toolchain@1.23.6",
			EvidenceList: evidence,
			Direct:       languages.DirectFlag(true),
		}, pkgs[2])
	}
}

// A module declaring a Go version older than 1.21 reports its requirements
// and no runtime package.
func TestGoModExtractorNoRuntimePackagesBeforeGo121(t *testing.T) {
	f, err := os.Open("./testdata/single-require.go.mod")
	require.NoError(t, err)
	defer f.Close()

	info, err := (&Extractor{}).Parse(f, "go.mod")
	require.NoError(t, err)

	for _, pkgs := range []languages.Packages{info.Direct(), info.Transitive()} {
		assert.Nil(t, pkgs.Find(StdlibPackage))
		assert.Nil(t, pkgs.Find(ToolchainPackage))
	}
}
