// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom_test

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/github/go-spdx/v2/spdxexp"
	"github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/xeipuuv/gojsonschema"
	"go.mondoo.com/mql/sbom"
	"go.mondoo.com/mql/sbom/generator"
)

// The tests download the official schemas. The CycloneDX schemas come from the
// main branch of the project's specification repository, the files that
// cyclonedx.org serves, so the tests follow each update. They don't come from
// cyclonedx.org itself, which has answered with an HTML error page and a 200
// status for hours at a time. The SPDX license and exception lists come from
// spdx.org and follow its updates too. SPDX publishes the 2.3 schema in its
// specification repository only, so that URL names the v2.3 release.
const (
	cycloneDXSchemaURL   = "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/"
	spdxLicenseListURL   = "https://spdx.org/licenses/licenses.json"
	spdxExceptionListURL = "https://spdx.org/licenses/exceptions.json"
	spdxSchemaURL        = "https://raw.githubusercontent.com/spdx/spdx-spec/v2.3/schemas/spdx-schema.json"
)

var schemaDownloads sync.Map

// downloadSchema returns the schema at url. It downloads each one once for the
// test run. A failed download fails the test: a skip would let the test pass
// when it checked nothing.
func downloadSchema(t *testing.T, url string) []byte {
	t.Helper()
	if raw, ok := schemaDownloads.Load(url); ok {
		return raw.([]byte)
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(url)
	require.NoError(t, err, "the schema tests need network access to download %s", url)
	defer resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode, "download %s", url)
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.True(t, json.Valid(raw), "download %s: the answer is not JSON, so the server sent an error page: %.200s", url, raw)
	schemaDownloads.Store(url, raw)
	return raw
}

// schemaBoms returns the documents the schema tests render: scan reports of
// real systems, and one document of license values that package metadata holds
// and that a strict consumer has rejected before.
func schemaBoms(t *testing.T) map[string]*sbom.Sbom {
	t.Helper()
	boms := map[string]*sbom.Sbom{}
	for _, name := range []string{"alpine", "linux-running-binaries", "windows-print-drivers"} {
		report, err := generator.LoadReport("./testdata/" + name + ".json")
		require.NoError(t, err)
		boms[name] = generator.GenerateBom(report)[0]
	}

	declared := func(name, license string) *sbom.Package {
		return &sbom.Package{
			Name: name, Version: "1.0", Purl: "pkg:npm/" + name + "@1.0",
			Licenses: sbom.DeclaredLicenses(license),
		}
	}
	boms["licenses"] = &sbom.Sbom{
		Asset:     &sbom.Asset{Name: "licenses", Platform: &sbom.Platform{Name: "macos", Version: "15.1"}},
		Generator: &sbom.Generator{Vendor: "Mondoo, Inc.", Name: "test", Version: "1.0.0"},
		Packages: []*sbom.Package{
			declared("listed", "MIT"),
			declared("lower-case", "mit"),
			declared("or-later", "Apache-2.0+"),
			declared("expression", "(MIT OR Apache-2.0) AND BSD-3-Clause"),
			declared("exception", "GPL-2.0-only WITH Classpath-exception-2.0"),
			declared("exception-alone", "Classpath-exception-2.0"),
			declared("exception-lower-case", "GPL-2.0-only WITH classpath-exception-2.0"),
			declared("exception-unlisted", "GPL-2.0-only WITH Acme-exception"),
			declared("unlicensed", "UNLICENSED"),
			declared("unknown", "UNKNOWN"),
			declared("unlisted-operand", "MIT AND UNKNOWN"),
			declared("free-text", "BSD-like, see LICENSE"),
			declared("license-ref", "LicenseRef-Acme"),
			declared("none", "NONE"),
			declared("noassertion", "NOASSERTION"),
			declared("no-identifier", "-"),
			declared("no-identifier-operand", "MIT AND -"),
			{Name: "scalar-unknown", Version: "1.0", Purl: "pkg:npm/scalar-unknown@1.0", License: "UNKNOWN"},
			{Name: "scalar-free-text", Version: "1.0", Purl: "pkg:npm/scalar-free-text@1.0", License: "GPLv2+ and MIT"},
			{Name: "undeclared", Version: "1.0", Purl: "pkg:npm/undeclared@1.0"},
		},
	}
	boms["identities"] = identitiesBom()
	return boms
}

// identitiesBom holds the package identities the extractors produce for the
// shapes that used to yield invalid purls, each as its extractor's own test
// pins it, plus one purl that is still invalid, so the writers' gate is
// exercised. Rendering it confirms the fixes hold at the document level, where
// a consumer reads them.
func identitiesBom() *sbom.Sbom {
	return &sbom.Sbom{
		Asset:     &sbom.Asset{Name: "identities", Platform: &sbom.Platform{Name: "filesystem"}},
		Generator: &sbom.Generator{Vendor: "Mondoo, Inc.", Name: "test", Version: "1.0.0"},
		Packages: []*sbom.Package{
			// swift/packageresolved: a version pin and a revision pin.
			{Name: "axorcist", Version: "0.2.2", Type: "swift",
				Purl: "pkg:swift/github.com/openclaw/AXorcist@0.2.2"},
			{Name: "mlx-audio-swift", Type: "swift",
				Purl: "pkg:swift/github.com/Neywa-Labs/mlx-audio-swift?vcs_url=git%2Bhttps:%2F%2Fgithub.com%2FNeywa-Labs%2Fmlx-audio-swift%40ff174ab2e961aa7516dedecf273be54c24b6426d"},
			// java/manifestmf: a manifest naming its group, with no version.
			{Name: "Gradle Wrapper", Type: "maven", Purl: "pkg:maven/org.gradle/gradle-wrapper"},
			// javascript/pnpmlock: git dependencies, one of whose URLs carried a token.
			{Name: "a", Version: "1.0.0", Type: "npm",
				Purl: "pkg:npm/a@1.0.0?vcs_url=git%2Bssh:%2F%2Fexample.com:2222%2Forg%2Fa.git%40aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
			{Name: "b", Version: "1.0.0", Type: "npm",
				Purl: "pkg:npm/b@1.0.0?vcs_url=git%2Bhttps:%2F%2Fgithub.com%2Ffoo%2Fbar.git%40bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
			{Name: "@1password/connect", Version: "1.4.2", Type: "npm", Purl: "pkg:npm/%401password/connect@1.4.2"},
			{Name: "debug", Version: "4.3.4", Type: "npm", Purl: "pkg:npm/debug@4.3.4"},
			// A purl no conformant parser accepts: the gate must keep it out.
			{Name: "invalid", Version: "1.0.0", Type: "npm", Purl: "pkg:npm/a%40git%2Bssh:/@1.0.0"},
		},
		Dependencies: []*sbom.Dependency{
			{Ref: "pkg:npm/a@1.0.0?vcs_url=git%2Bssh:%2F%2Fexample.com:2222%2Forg%2Fa.git%40aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				DependencyRefs: []string{"pkg:npm/debug@4.3.4"}},
		},
	}
}

// requireConformingPurl fails unless purl parses under the purl specification,
// and carries the namespace its type requires.
func requireConformingPurl(t *testing.T, where, purl string) {
	t.Helper()
	p, err := packageurl.FromString(purl)
	if !assert.NoError(t, err, "%s: purl %q", where, purl) {
		return
	}
	assert.NotEmpty(t, p.Name, "%s: purl %q has no name", where, purl)
	switch p.Type {
	case packageurl.TypeMaven, packageurl.TypeSwift, packageurl.TypeGithub:
		assert.NotEmpty(t, p.Namespace, "%s: a %s purl requires a namespace: %q", where, p.Type, purl)
	}
	assert.NotContains(t, purl, "TOKEN", "%s: a credential reached the purl", where)
}

// TestCycloneDXConformance checks what the CycloneDX schema cannot: the root
// component's type means what was scanned (CycloneDX 1.6 defines `device` as
// hardware), and every purl conforms to the purl specification.
func TestCycloneDXConformance(t *testing.T) {
	for name, bom := range schemaBoms(t) {
		t.Run(name, func(t *testing.T) {
			var doc struct {
				Metadata struct {
					Component struct {
						Type string `json:"type"`
					} `json:"component"`
				} `json:"metadata"`
				Components []struct {
					Name    string `json:"name"`
					Version string `json:"version"`
					Purl    string `json:"purl"`
				} `json:"components"`
			}
			require.NoError(t, json.Unmarshal(renderForSchema(t, sbom.FormatCycloneDxJSON, bom), &doc))
			assert.Contains(t, []string{"application", "container", "operating-system"}, doc.Metadata.Component.Type)
			for _, c := range doc.Components {
				if c.Purl != "" {
					requireConformingPurl(t, c.Name, c.Purl)
				}
			}
		})
	}
	t.Run("the gate keeps the package and drops its purl", func(t *testing.T) {
		var doc struct {
			Components []struct {
				Name string `json:"name"`
				Purl string `json:"purl"`
			} `json:"components"`
		}
		require.NoError(t, json.Unmarshal(renderForSchema(t, sbom.FormatCycloneDxJSON, identitiesBom()), &doc))
		found := false
		for _, c := range doc.Components {
			if c.Name == "invalid" {
				found = true
				// The bom-ref is unchanged: CycloneDX defines it as an opaque
				// identifier, and the dependency graph refers to it.
				assert.Empty(t, c.Purl)
			}
		}
		assert.True(t, found, "the package stays in the document")
	})
}

// TestSPDXConformance checks the SPDX 2.3 requirements the schema leaves
// optional or cannot express: the document DESCRIBES exactly one element
// (§6.1), every package states a downloadLocation (§7.7), every package can be
// reached from the described element, and every purl conforms.
func TestSPDXConformance(t *testing.T) {
	for name, bom := range schemaBoms(t) {
		t.Run(name, func(t *testing.T) {
			var doc struct {
				Packages []struct {
					ID       string `json:"SPDXID"`
					Name     string `json:"name"`
					Version  string `json:"versionInfo"`
					Download string `json:"downloadLocation"`
					Refs     []struct {
						Type    string `json:"referenceType"`
						Locator string `json:"referenceLocator"`
					} `json:"externalRefs"`
				} `json:"packages"`
				Relationships []struct {
					A    string `json:"spdxElementId"`
					B    string `json:"relatedSpdxElement"`
					Type string `json:"relationshipType"`
				} `json:"relationships"`
			}
			require.NoError(t, json.Unmarshal(renderForSchema(t, sbom.FormatSpdxJSON, bom), &doc))

			root := ""
			edges := map[string][]string{}
			for _, r := range doc.Relationships {
				switch r.Type {
				case "DESCRIBES":
					assert.Empty(t, root, "more than one DESCRIBES")
					assert.Equal(t, "SPDXRef-DOCUMENT", r.A)
					root = r.B
				case "DEPENDS_ON":
					edges[r.A] = append(edges[r.A], r.B)
				}
			}
			require.NotEmpty(t, root, "the document describes nothing")

			reached := map[string]bool{root: true}
			for queue := []string{root}; len(queue) > 0; queue = queue[1:] {
				for _, next := range edges[queue[0]] {
					if !reached[next] {
						reached[next] = true
						queue = append(queue, next)
					}
				}
			}
			for _, p := range doc.Packages {
				assert.NotEmpty(t, p.Download, "%s: downloadLocation", p.Name)
				assert.True(t, reached[p.ID], "%s is not reachable from the described element", p.Name)
				for _, ref := range p.Refs {
					if ref.Type == "purl" {
						requireConformingPurl(t, p.Name, ref.Locator)
					}
				}
			}
		})
	}
}

func renderForSchema(t *testing.T, format string, bom *sbom.Sbom) []byte {
	t.Helper()
	handler := sbom.New(format)
	handler.ApplyOptions(sbom.WithEvidence(), sbom.WithCPE())
	var out strings.Builder
	require.NoError(t, handler.Render(&out, bom))
	return []byte(out.String())
}

// requireSchemaValid validates doc against the schema at schemaURL. The schemas
// at refs are loaded first: a schema refers to them by a URL under its "$id",
// which is not where they are published.
func requireSchemaValid(t *testing.T, doc []byte, schemaURL string, refs ...string) {
	t.Helper()
	loader := gojsonschema.NewSchemaLoader()
	for _, ref := range refs {
		require.NoError(t, loader.AddSchemas(gojsonschema.NewBytesLoader(downloadSchema(t, ref))))
	}
	schema, err := loader.Compile(gojsonschema.NewBytesLoader(downloadSchema(t, schemaURL)))
	require.NoError(t, err)
	result, err := schema.Validate(gojsonschema.NewBytesLoader(doc))
	require.NoError(t, err)
	for _, e := range result.Errors() {
		t.Errorf("%s: %s", schemaURL, e)
	}
}

// TestCycloneDXIsSchemaValid validates rendered documents against the official
// CycloneDX 1.7 schema, and then validates each license expression. The schema
// restricts license.id to the SPDX license list, which a value such as
// "UNLICENSED" is not on.
func TestCycloneDXIsSchemaValid(t *testing.T) {
	for name, bom := range schemaBoms(t) {
		t.Run(name, func(t *testing.T) {
			raw := renderForSchema(t, sbom.FormatCycloneDxJSON, bom)
			requireSchemaValid(t, raw,
				cycloneDXSchemaURL+"bom-1.7.schema.json",
				cycloneDXSchemaURL+"spdx.schema.json",
				cycloneDXSchemaURL+"jsf-0.82.schema.json",
				cycloneDXSchemaURL+"cryptography-defs.schema.json")

			// The schema accepts any string as an expression. The specification
			// requires a valid SPDX expression.
			var doc struct {
				Components []struct {
					Name     string `json:"name"`
					Licenses []struct {
						Expression string `json:"expression"`
					} `json:"licenses"`
				} `json:"components"`
			}
			require.NoError(t, json.Unmarshal(raw, &doc))
			for _, c := range doc.Components {
				for _, l := range c.Licenses {
					if l.Expression != "" {
						requireValidExpression(t, c.Name+" expression", l.Expression)
					}
				}
			}
		})
	}
}

// TestCycloneDXLicenseIDListMatchesSchema compares cyclonedx_license_ids.txt
// with the enum of spdx.schema.json, the list that the CycloneDX schema accepts
// in license.id. When CycloneDX publishes a new list, this test fails until the
// file has the same identifiers.
func TestCycloneDXLicenseIDListMatchesSchema(t *testing.T) {
	var schema struct {
		Enum []string `json:"enum"`
	}
	require.NoError(t, json.Unmarshal(downloadSchema(t, cycloneDXSchemaURL+"spdx.schema.json"), &schema))
	require.NotEmpty(t, schema.Enum)

	raw, err := os.ReadFile("cyclonedx_license_ids.txt")
	require.NoError(t, err)
	require.Equal(t, schema.Enum, strings.Fields(string(raw)))
}

// TestSPDXLicenseIDListMatchesSPDX compares spdx_license_ids.txt with the
// license list that SPDX publishes. When SPDX publishes a new list, this test
// fails until the file has the same identifiers.
func TestSPDXLicenseIDListMatchesSPDX(t *testing.T) {
	var list struct {
		Licenses []struct {
			LicenseID string `json:"licenseId"`
		} `json:"licenses"`
	}
	require.NoError(t, json.Unmarshal(downloadSchema(t, spdxLicenseListURL), &list))
	require.NotEmpty(t, list.Licenses)
	var published []string
	for _, l := range list.Licenses {
		published = append(published, l.LicenseID)
	}

	raw, err := os.ReadFile("spdx_license_ids.txt")
	require.NoError(t, err)
	require.ElementsMatch(t, published, strings.Fields(string(raw)))
}

// TestSPDXExceptionIDListMatchesSPDX compares spdx_exception_ids.txt with the
// exceptions list that SPDX publishes. When SPDX publishes a new list, this
// test fails until the file has the same identifiers.
func TestSPDXExceptionIDListMatchesSPDX(t *testing.T) {
	var list struct {
		Exceptions []struct {
			LicenseExceptionID string `json:"licenseExceptionId"`
		} `json:"exceptions"`
	}
	require.NoError(t, json.Unmarshal(downloadSchema(t, spdxExceptionListURL), &list))
	require.NotEmpty(t, list.Exceptions)
	var published []string
	for _, e := range list.Exceptions {
		published = append(published, e.LicenseExceptionID)
	}

	raw, err := os.ReadFile("spdx_exception_ids.txt")
	require.NoError(t, err)
	require.ElementsMatch(t, published, strings.Fields(string(raw)))
}

// requireValidExpression validates a license expression with GitHub's SPDX
// expression library: the grammar, and each identifier against the SPDX license
// list. A JSON schema cannot do this, because it types the field as a string.
func requireValidExpression(t *testing.T, where, expression string) {
	t.Helper()
	if valid, _ := spdxexp.ValidateLicenses([]string{expression}); !valid {
		t.Errorf("%s: %q is not a valid SPDX license expression", where, expression)
	}
}

// TestSPDXIsSchemaValid validates rendered documents against the official SPDX
// 2.3 schema, and then validates what the schema cannot: every license field
// holds a valid SPDX expression, NONE or NOASSERTION, and the document defines
// every LicenseRef-* that it uses.
func TestSPDXIsSchemaValid(t *testing.T) {
	for name, bom := range schemaBoms(t) {
		t.Run(name, func(t *testing.T) {
			raw := renderForSchema(t, sbom.FormatSpdxJSON, bom)
			requireSchemaValid(t, raw, spdxSchemaURL)

			var doc struct {
				Packages []struct {
					Name             string `json:"name"`
					LicenseDeclared  string `json:"licenseDeclared"`
					LicenseConcluded string `json:"licenseConcluded"`
				} `json:"packages"`
				HasExtractedLicensingInfos []struct {
					LicenseID string `json:"licenseId"`
				} `json:"hasExtractedLicensingInfos"`
			}
			require.NoError(t, json.Unmarshal(raw, &doc))
			defined := map[string]bool{}
			for _, e := range doc.HasExtractedLicensingInfos {
				defined[e.LicenseID] = true
			}

			for _, p := range doc.Packages {
				for field, value := range map[string]string{
					"licenseDeclared": p.LicenseDeclared, "licenseConcluded": p.LicenseConcluded,
				} {
					if value == "NONE" || value == "NOASSERTION" {
						continue
					}
					requireValidExpression(t, p.Name+" "+field, value)
					for _, operand := range strings.FieldsFunc(value, func(r rune) bool {
						return r == ' ' || r == '(' || r == ')'
					}) {
						if strings.HasPrefix(operand, "LicenseRef-") && !defined[operand] {
							t.Errorf("%s %s = %q: %s is not in hasExtractedLicensingInfos", p.Name, field, value, operand)
						}
					}
				}
			}
		})
	}
}
