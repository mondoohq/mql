// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidatePurl(t *testing.T) {
	tests := []struct {
		name  string
		purl  string
		valid bool
	}{
		// Measured: xgrep c65a59ed SBOM of oven-sh/bun, 2026-12-10. A pnpm git
		// dependency key split at its last "@" produced this empty-name purl.
		{"npm purl with an empty name", "pkg:npm/a%40git%2Bssh:/@1.0.0", false},
		// Measured: xgrep c65a59ed SBOM of openclaw, 2026-12-10. The purl
		// spec requires a swift namespace (the repository host and owner).
		{"swift purl without a namespace", "pkg:swift/axorcist@0.2.2", false},
		// Synthetic: the same pin with the namespace the purl spec requires.
		{"swift purl with a namespace", "pkg:swift/github.com/openclaw/axorcist@0.2.2", true},
		// Measured: xgrep c65a59ed SBOM of spring-boot, 2026-12-10, read from
		// gradle-wrapper.jar's MANIFEST.MF.
		{"maven purl without a groupId", "pkg:maven/Gradle%20Wrapper", false},
		// Synthetic: an ordinary maven coordinate; no target showed this shape failing.
		{"maven purl with a groupId", "pkg:maven/org.gradle/gradle-wrapper@8.10", true},
		// Synthetic: a github purl names its owner.
		{"github purl without an owner", "pkg:github/repo@v1.0.0", false},
		// Synthetic: the Go standard library has no namespace, and every
		// producer writes it that way.
		{"golang stdlib", "pkg:golang/stdlib@v1.23.4", true},
		// Synthetic: an ordinary scoped npm package.
		{"scoped npm purl", "pkg:npm/%40babel/core@7.24.0", true},
		// Synthetic: not a purl at all.
		{"no scheme", "npm/left-pad@1.3.0", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validatePurl(tt.purl)
			if tt.valid {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}

func TestEmittedVersion(t *testing.T) {
	// Synthetic: version and purl agree; nothing changes.
	assert.Equal(t, "1.3.0", emittedVersion(&Package{Version: "1.3.0"}, "pkg:npm/left-pad@1.3.0"))
	// Synthetic: they disagree, and the purl is what vulnerability matching
	// keys on, so its version is written to both.
	assert.Equal(t, "1.3.0", emittedVersion(&Package{Version: "^1.3.0"}, "pkg:npm/left-pad@1.3.0"))
	// Synthetic: no purl, or a purl with no version, leaves the version alone.
	assert.Equal(t, "1.3.0", emittedVersion(&Package{Version: "1.3.0"}, ""))
	assert.Equal(t, "1.3.0", emittedVersion(&Package{Version: "1.3.0"}, "pkg:npm/left-pad"))
}

// gatedBom carries one package with a purl a strict consumer refuses, next to
// one that is fine, and an edge between them.
func gatedBom() *Sbom {
	return &Sbom{
		Generator: &Generator{Vendor: "Mondoo, Inc", Name: "test", Version: "1"},
		Asset:     &Asset{Name: "openclaw", Platform: &Platform{Name: "filesystem"}},
		Packages: []*Package{
			{Name: "app", Version: "1.0.0", Type: "npm", Purl: "pkg:npm/app@1.0.0"},
			{Name: "axorcist", Version: "0.2.2", Type: "swift", Purl: "pkg:swift/axorcist@0.2.2"},
		},
		Dependencies: []*Dependency{{Ref: "pkg:npm/app@1.0.0", DependencyRefs: []string{"pkg:swift/axorcist@0.2.2"}}},
	}
}

func TestCycloneDXDropsAPurlAConsumerCannotParse(t *testing.T) {
	var doc struct {
		Components []struct {
			BOMRef string `json:"bom-ref"`
			Name   string `json:"name"`
			Purl   string `json:"purl"`
		} `json:"components"`
		Dependencies []struct {
			Ref       string   `json:"ref"`
			DependsOn []string `json:"dependsOn"`
		} `json:"dependencies"`
	}
	require.NoError(t, json.Unmarshal([]byte(renderBom(t, FormatCycloneDxJSON, gatedBom())), &doc))

	byName := map[string]string{}
	for _, c := range doc.Components {
		byName[c.Name] = c.Purl
	}
	// The package stays, without its purl.
	require.Contains(t, byName, "axorcist")
	assert.Empty(t, byName["axorcist"])
	assert.Equal(t, "pkg:npm/app@1.0.0", byName["app"])

	// The bom-ref is unchanged, so the edge to it still resolves.
	require.Len(t, doc.Dependencies, 1)
	assert.Equal(t, []string{"pkg:swift/axorcist@0.2.2"}, doc.Dependencies[0].DependsOn)
}

func TestSPDXDropsAPurlAConsumerCannotParse(t *testing.T) {
	out := renderBom(t, FormatSpdxJSON, gatedBom())
	assert.NotContains(t, out, "pkg:swift/axorcist")
	assert.Contains(t, out, `"name": "axorcist"`)
	assert.Contains(t, out, "pkg:npm/app@1.0.0")
}
