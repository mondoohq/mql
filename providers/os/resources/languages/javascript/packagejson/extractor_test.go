// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packagejson

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/sbom"
)

func TestPackageJsonExtractor(t *testing.T) {
	f, err := os.Open("./testdata/express-package.json")
	require.NoError(t, err)
	defer f.Close()

	info, err := (&Extractor{}).Parse(f, "path/node_modules/express/package.json")
	assert.Nil(t, err)

	root := info.Root()

	assert.Equal(t, &languages.Package{
		Name:         "express",
		Version:      "4.16.4",
		Description:  "Fast, unopinionated, minimalist web framework",
		Author:       "TJ Holowaychuk",
		License:      "MIT",
		Purl:         "pkg:npm/express@4.16.4",
		Cpes:         []string{"cpe:2.3:a:express:express:4.16.4:*:*:*:*:*:*:*"},
		EvidenceList: []*sbom.Evidence{{Type: sbom.EvidenceType_EVIDENCE_TYPE_FILE, Value: "path/node_modules/express/package.json"}},
	}, root, "express package is not as expected")

	// an installed manifest lists only itself: its 16 pinned and 14 ranged
	// dependencies are installed in node_modules directories of their own
	list := info.Transitive()
	assert.Equal(t, 1, len(list))

	// ensure the package is in the list — Find returns the root entry,
	// which carries the package.json description/author/license.
	p := list.Find("express")
	assert.Equal(t, &languages.Package{
		Name:         "express",
		Version:      "4.16.4",
		Description:  "Fast, unopinionated, minimalist web framework",
		Author:       "TJ Holowaychuk",
		License:      "MIT",
		Purl:         "pkg:npm/express@4.16.4",
		Cpes:         []string{"cpe:2.3:a:express:express:4.16.4:*:*:*:*:*:*:*"},
		EvidenceList: []*sbom.Evidence{{Type: sbom.EvidenceType_EVIDENCE_TYPE_FILE, Value: "path/node_modules/express/package.json"}},
	}, p, "express package is not as expected")

	// "path-to-regexp": "0.1.7" is pinned, but the installed copy is the one
	// in its own directory
	assert.Nil(t, list.Find("path-to-regexp"), "an installed manifest's pin must not be listed")

	// "range-parser": "~1.2.0" is a range, not an installed version
	assert.Nil(t, list.Find("range-parser"), "a dependency declared with a range must not be listed")
	for _, pkg := range list {
		assert.NotContains(t, pkg.Version, "~", pkg.Name)
		assert.NotContains(t, pkg.Version, "^", pkg.Name)
	}
}

func TestPackageJsonDeclaredRangesAreNotPackages(t *testing.T) {
	raw := `{"name":"web","version":"1.0.0","dependencies":{"debug":"4","ms":"^2.1.3","tslib":"2.8.1"}}`
	info, err := (&Extractor{}).Parse(strings.NewReader(raw), "/srv/web/package.json")
	require.NoError(t, err)

	list := info.Transitive()
	require.Len(t, list, 1)
	assert.Nil(t, list.Find("web"), "a project's own manifest is not an installed package")
	assert.Nil(t, list.Find("debug"), `"debug": "4" accepts every 4.x release`)
	assert.Nil(t, list.Find("ms"))
	tslib := list.Find("tslib")
	require.NotNil(t, tslib)
	assert.Equal(t, "2.8.1", tslib.Version)
	assert.Equal(t, "pkg:npm/tslib@2.8.1", tslib.Purl)
}

// A manifest's own name and version are a package only when it is installed.
// Synthetic: paths are invented; the shapes are a project subdirectory, an
// editor extension, a grammar bundle, and installs from npm, Windows' global
// prefix, pnpm and the npm bundled with Node.js.
func TestPackageJsonTransitiveIdentity(t *testing.T) {
	cases := []struct {
		name      string
		raw       string
		filename  string
		installed bool
		want      []string
	}{
		{
			name:     "project named like a registry package",
			raw:      `{"name":"playwright","version":"1.0.0","dependencies":{"@playwright/test":"1.59.1","dotenv":"^16.0.0"}}`,
			filename: "/home/dev/git/web/src/playwright/package.json",
			want:     []string{"@playwright/test@1.59.1"},
		},
		{
			name:     "editor extension",
			raw:      `{"name":"grunt","version":"1.0.0","publisher":"vscode"}`,
			filename: `C:\Program Files\Editor\resources\app\extensions\grunt\package.json`,
		},
		{
			name:     "grammar bundle",
			raw:      `{"name":"handlebars","version":"1.0.0","contributes":{"grammars":[]}}`,
			filename: "/opt/ide/plugins/textmate/lib/bundles/handlebars/package.json",
		},
		{
			name:     "installed under node_modules",
			raw:      `{"name":"lodash","version":"4.17.20"}`,
			filename: "/srv/app/node_modules/lodash/package.json",
			want:     []string{"lodash@4.17.20"},
		},
		{
			name:     "installed under the Windows global prefix",
			raw:      `{"name":"npm","version":"10.9.2"}`,
			filename: `C:\Users\dev\AppData\Roaming\npm\node_modules\npm\package.json`,
			want:     []string{"npm@10.9.2"},
		},
		{
			name:     "pnpm's own copy",
			raw:      `{"name":"pnpm","version":"9.15.0"}`,
			filename: "/home/dev/.local/share/pnpm/.tools/pnpm/9.15.0/node_modules/pnpm/package.json",
			want:     []string{"pnpm@9.15.0"},
		},
		{
			name:      "module root the caller marks installed",
			raw:       `{"name":"lodash","version":"4.17.21"}`,
			filename:  "/usr/share/nodejs/lodash/package.json",
			installed: true,
			want:      []string{"lodash@4.17.21"},
		},
		{
			name:     "private workspace package under node_modules",
			raw:      `{"name":"ui","version":"1.0.0","private":true,"dependencies":{"react":"18.3.1"}}`,
			filename: "/srv/app/node_modules/ui/package.json",
		},
		{
			name:     "installed under node_modules with pinned dependencies",
			raw:      `{"name":"agent-base","version":"7.1.4","dependencies":{"debug":"4","tslib":"2.8.1"}}`,
			filename: "/srv/app/node_modules/agent-base/package.json",
			want:     []string{"agent-base@7.1.4"},
		},
		{
			// Measured: Ubuntu 26.10, node-lodash 4.18.1+dfsg1-2, 2026-12-05,
			// dependencies of /usr/share/nodejs/lodash-cli/package.json
			name:      "module root package with pinned dependencies",
			raw:       `{"name":"lodash-cli","version":"4.17.21","dependencies":{"closure-compiler":"0.2.12","glob":"7.1.1","lodash":"4.17.20","semver":"5.3.0","uglify-js":"2.7.5"}}`,
			filename:  "/usr/share/nodejs/lodash-cli/package.json",
			installed: true,
			want:      []string{"lodash-cli@4.17.21"},
		},
		{
			name:      "private package in a module root",
			raw:       `{"name":"internal-tool","version":"1.0.0","private":"true"}`,
			filename:  "/usr/share/nodejs/internal-tool/package.json",
			installed: true,
		},
		{
			name: "no filename",
			raw:  `{"name":"lodash","version":"4.17.20"}`,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			info, err := (&Extractor{Installed: c.installed}).Parse(strings.NewReader(c.raw), c.filename)
			require.NoError(t, err)

			var got []string
			for _, pkg := range info.Transitive() {
				got = append(got, pkg.Name+"@"+pkg.Version)
			}
			assert.ElementsMatch(t, c.want, got)

			// the root still names the project the manifest describes
			var m struct{ Name, Version string }
			require.NoError(t, json.Unmarshal([]byte(c.raw), &m))
			assert.Equal(t, m.Name, info.Root().Name)
			assert.Equal(t, m.Version, info.Root().Version)
		})
	}
}

func TestPackageJsonExtractorAuthorForms(t *testing.T) {
	// package.json supports two `author` shapes — string ("Name <email>")
	// and object ({"name":..., "email":..., "url":...}). Both must
	// surface as the bare name on languages.Package.Author.
	cases := []struct {
		name     string
		raw      string
		wantName string
	}{
		{
			name:     "string with email and url",
			raw:      `{"name":"x","version":"1","author":"Jane Doe <jane@example.com> (https://example.com)"}`,
			wantName: "Jane Doe",
		},
		{
			name:     "string with name only",
			raw:      `{"name":"x","version":"1","author":"Jane Doe"}`,
			wantName: "Jane Doe",
		},
		{
			name:     "object form",
			raw:      `{"name":"x","version":"1","author":{"name":"Jane Doe","email":"jane@example.com"}}`,
			wantName: "Jane Doe",
		},
		{
			name:     "missing author",
			raw:      `{"name":"x","version":"1"}`,
			wantName: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			info, err := (&Extractor{}).Parse(strings.NewReader(tc.raw), "p/package.json")
			require.NoError(t, err)
			assert.Equal(t, tc.wantName, info.Root().Author)
		})
	}
}

// TestPackageJsonLicenseForms is the regression test for the deprecated
// `licenses` array being ignored: `licenseExpression` read only `license`, so a
// package published before npm settled on that field reported no license at
// all. npm deprecated the array in 2014, but the registry does not rewrite what
// was already published, and those packages are still installed today.
//
// The testdata fixtures for both deprecated shapes were already checked in —
// only the parser never read them.
func TestPackageJsonLicenseForms(t *testing.T) {
	for _, c := range []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "current license string",
			raw:  `{"name":"x","version":"1","license":"MIT"}`,
			want: "MIT",
		},
		{
			// An SPDX expression is one string and must survive intact.
			name: "license string carrying an expression",
			raw:  `{"name":"x","version":"1","license":"(MIT OR Apache-2.0)"}`,
			want: "(MIT OR Apache-2.0)",
		},
		{
			// The deprecated object form of `license`.
			name: "license object",
			raw:  `{"name":"x","version":"1","license":{"type":"ISC","url":"https://opensource.org/licenses/ISC"}}`,
			want: "ISC",
		},
		{
			// The form this fix is about, and the one that read empty before.
			name: "deprecated licenses array",
			raw: `{"name":"x","version":"1","licenses":[` +
				`{"type":"MIT","url":"https://www.opensource.org/licenses/mit-license.php"},` +
				`{"type":"Apache-2.0","url":"https://opensource.org/licenses/apache2.0.php"}]}`,
			want: "(MIT OR Apache-2.0)",
		},
		{
			// A one-member array must not acquire parentheses: "(MIT)" is a
			// different string to every consumer comparing identifiers.
			name: "licenses array with one member",
			raw:  `{"name":"x","version":"1","licenses":[{"type":"MIT","url":"https://example.com"}]}`,
			want: "MIT",
		},
		{
			// Some packages wrote the array members as bare strings.
			name: "licenses array of strings",
			raw:  `{"name":"x","version":"1","licenses":["MIT","Apache-2.0"]}`,
			want: "(MIT OR Apache-2.0)",
		},
		{
			// `license` is the field npm kept; the array is the legacy fallback.
			name: "license wins over licenses",
			raw:  `{"name":"x","version":"1","license":"MIT","licenses":[{"type":"Apache-2.0"}]}`,
			want: "MIT",
		},
		{
			// A `license` that names nothing is not a statement, so the legacy
			// array is still read.
			name: "license naming nothing falls through to licenses",
			raw:  `{"name":"x","version":"1","license":{"url":"https://example.com"},"licenses":[{"type":"MIT"}]}`,
			want: "MIT",
		},
		{
			// A link to the terms is not the identity of the terms. Reporting
			// the URL in a field consumers read as an identifier is worse than
			// reporting nothing.
			name: "a url alone is not a license",
			raw:  `{"name":"x","version":"1","licenses":[{"url":"https://opensource.org/licenses/ISC"}]}`,
			want: "",
		},
		{
			name: "no license stated",
			raw:  `{"name":"x","version":"1"}`,
			want: "",
		},
		{
			name: "empty license string",
			raw:  `{"name":"x","version":"1","license":""}`,
			want: "",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			info, err := (&Extractor{}).Parse(strings.NewReader(c.raw), "p/package.json")
			require.NoError(t, err)
			assert.Equal(t, c.want, info.Root().License)
		})
	}
}

// TestPackageJsonLicenseFixtures runs the same fix against the checked-in
// fixtures for the two deprecated shapes, which reported "" before.
func TestPackageJsonLicenseFixtures(t *testing.T) {
	for _, c := range []struct{ fixture, want string }{
		{"./testdata/license_spdx.json", "BSD-3-Clause"},
		{"./testdata/license_spdx_expression.json", "(MIT OR Apache-2.0)"},
		{"./testdata/license_deprecated_01.json", "ISC"},
		{"./testdata/license_deprecated_02.json", "(MIT OR Apache-2.0)"},
	} {
		t.Run(c.fixture, func(t *testing.T) {
			f, err := os.Open(c.fixture)
			require.NoError(t, err)
			defer f.Close()

			info, err := (&Extractor{}).Parse(f, "p/package.json")
			require.NoError(t, err)
			assert.Equal(t, c.want, info.Root().License)
		})
	}
}

// TestPackageJsonLicenseBounds covers the size bounds on package.json's license
// fields. The deprecated `licenses` array is the worst case in any ecosystem
// here: it is a JSON array of registry-supplied strings with no bound of its
// own, and what it produces flows into SBOM documents, SARIF and generated
// NOTICE files.
//
// The cap is a literal here rather than the constant the implementation reads:
// an expectation taken from the same constant would move with it and pin
// nothing.
func TestPackageJsonLicenseBounds(t *testing.T) {
	// A license identifier of exactly n bytes, carrying nothing that needs JSON
	// escaping.
	name := func(n int) string { return strings.Repeat("a", n) }

	// 500 members, each individually a valid identifier.
	many := make([]string, 500)
	for i := range many {
		many[i] = `{"type":"MIT"}`
	}

	for _, c := range []struct {
		name string
		raw  string
		want string
	}{
		{
			// A real name is nowhere near the cap and must keep being reported.
			name: "a full license name is well under the cap",
			raw:  `{"name":"x","version":"1","license":"GNU Lesser General Public License, Version 2.1"}`,
			want: "GNU Lesser General Public License, Version 2.1",
		},
		{
			name: "an oversized license string is dropped",
			raw:  `{"name":"x","version":"1","license":"` + name(300) + `"}`,
			want: "",
		},
		{
			// An oversized `license` names nothing usable, so the legacy array
			// is still consulted — the same fallthrough as a `license` that
			// carries only a url.
			name: "an oversized license falls through to the legacy array",
			raw:  `{"name":"x","version":"1","license":"` + name(300) + `","licenses":[{"type":"MIT"}]}`,
			want: "MIT",
		},
		{
			// The oversized member is the only thing wrong with the array.
			name: "an oversized member does not take its siblings with it",
			raw:  `{"name":"x","version":"1","licenses":[{"type":"` + name(300) + `"},{"type":"MIT"}]}`,
			want: "MIT",
		},
		{
			name: "an array past the total cap is dropped",
			raw:  `{"name":"x","version":"1","licenses":[` + strings.Join(many, ",") + `]}`,
			want: "",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			info, err := (&Extractor{}).Parse(strings.NewReader(c.raw), "p/package.json")
			require.NoError(t, err)
			assert.Equal(t, c.want, info.Root().License)
		})
	}
}

func TestPackageJsonWorkspacePatterns(t *testing.T) {
	cases := map[string]struct {
		manifest string
		want     []string
	}{
		"array": {
			manifest: `{"name": "root", "workspaces": ["packages/*", "apps/web"]}`,
			want:     []string{"packages/*", "apps/web"},
		},
		"object with packages": {
			manifest: `{"name": "root", "workspaces": {"packages": ["packages/*"], "nohoist": ["**/react"]}}`,
			want:     []string{"packages/*"},
		},
		"absent": {
			manifest: `{"name": "root"}`,
		},
		"null": {
			manifest: `{"name": "root", "workspaces": null}`,
		},
		"empty array": {
			manifest: `{"name": "root", "workspaces": []}`,
		},
		"object without packages": {
			manifest: `{"name": "root", "workspaces": {"nohoist": ["**/react"]}}`,
		},
		"string": {
			manifest: `{"name": "root", "workspaces": "packages/*"}`,
		},
		"number": {
			manifest: `{"name": "root", "workspaces": 1}`,
		},
		"packages is not an array": {
			manifest: `{"name": "root", "workspaces": {"packages": "packages/*"}}`,
		},
		"non-string and empty members are skipped": {
			manifest: `{"name": "root", "workspaces": ["packages/*", 1, null, "", {"a": "b"}, "tools/*"]}`,
			want:     []string{"packages/*", "tools/*"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			bom, err := (&Extractor{}).Parse(strings.NewReader(tc.manifest), "package.json")
			require.NoError(t, err)
			assert.Equal(t, tc.want, WorkspacePatterns(bom))
			assert.Equal(t, "root", bom.Root().Name, "a malformed workspaces field keeps the rest of the manifest")
		})
	}

	assert.Nil(t, WorkspacePatterns(nil))
}
