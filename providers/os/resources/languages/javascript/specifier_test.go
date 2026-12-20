// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package javascript

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClassifySpecifier(t *testing.T) {
	tests := []struct {
		spec string
		want SpecifierKind
	}{
		// Measured: n8n a2dc875f, packages/cli/package.json and
		// pnpm-workspace.yaml, 2026-12-10.
		{"catalog:", SpecifierCatalog},
		{"catalog:typescript-tooling", SpecifierCatalog},
		{"workspace:*", SpecifierWorkspace},
		{"^4.0.112", SpecifierVersion},
		{"3.25.76", SpecifierVersion},
		{"npm:typescript@7.0.2", SpecifierAlias},

		// Synthetic: the range syntax npm documents; no target showed these.
		{"~1.2", SpecifierVersion},
		{"1.x", SpecifierVersion},
		{"*", SpecifierVersion},
		{"", SpecifierVersion},
		{">=1.2.0 <2", SpecifierVersion},
		{">= 2.1.2 < 3.0.0", SpecifierVersion},
		{"1.2.3 - 2.0.0", SpecifierVersion},
		{"^1 || ^2.1.0 <2.5", SpecifierVersion},
		{"v1.2.3", SpecifierVersion},
		{"1.2.3-rc.1", SpecifierVersion},

		// Synthetic: the non-version forms npm and pnpm accept.
		{"workspace:^1.0.0", SpecifierWorkspace},
		{"file:../lib", SpecifierPath},
		{"link:../lib", SpecifierPath},
		{"./vendor/a.tgz", SpecifierPath},
		{"git+https://github.com/owner/repo.git#v1.0.0", SpecifierURL},
		{"git+ssh://git@github.com/owner/repo.git", SpecifierURL},
		{"https://example.com/a-1.0.0.tgz", SpecifierURL},
		{"github:owner/repo", SpecifierURL},
		{"owner/repo#main", SpecifierURL},
		{"latest", SpecifierTag},
		{"next", SpecifierTag},

		// Synthetic: forms at the edges of each kind.
		{"workspace:", SpecifierWorkspace},
		{"catalog:default", SpecifierCatalog},
		{"npm:@scope/pkg@^1.0.0", SpecifierAlias},
		{"git@github.com:owner/repo.git", SpecifierURL},
		{"git://github.com/owner/repo.git", SpecifierURL},
		{"git+file:///srv/repo.git", SpecifierURL},
		{"gitlab:owner/repo", SpecifierURL},
		{"bitbucket:owner/repo#v2", SpecifierURL},
		{"owner/repo", SpecifierURL},
		{"https://registry.npmjs.org/a/-/a-1.0.0.tgz", SpecifierURL},
		{".", SpecifierPath},
		{"..", SpecifierPath},
		{"../lib", SpecifierPath},
		{"~/lib", SpecifierPath},
		{"/opt/lib", SpecifierPath},
		{`..\lib`, SpecifierPath},
		{`C:\lib`, SpecifierPath},
		{"portal:../lib", SpecifierPath},
		{"x", SpecifierVersion},
		{"=1.2.3", SpecifierVersion},
		{"1.2.3+build.1", SpecifierVersion},
		{" ^1.0.0\t", SpecifierVersion},
		{"   ", SpecifierVersion},

		// Synthetic: garbage is never a version.
		{"^", SpecifierTag},
		{"1.2.3.4", SpecifierTag},
		{"foo bar", SpecifierTag},
		{"!!!", SpecifierTag},
		{"@scope/name", SpecifierTag},
		{"owner/repo/extra", SpecifierTag},
	}
	for _, tt := range tests {
		t.Run(tt.spec, func(t *testing.T) {
			assert.Equal(t, tt.want, ClassifySpecifier(tt.spec))
		})
	}
}

func TestParseAlias(t *testing.T) {
	tests := []struct {
		spec, name, target string
		ok                 bool
	}{
		// Measured: n8n a2dc875f, pnpm-workspace.yaml catalog
		// typescript-tooling, 2026-12-10.
		{"npm:typescript@7.0.2", "typescript", "7.0.2", true},
		{"npm:@typescript/typescript6@6.0.2", "@typescript/typescript6", "6.0.2", true},
		// Synthetic: an alias with no version, and inputs that are not aliases.
		{"npm:lodash", "lodash", "", true},
		{"npm:@scope/pkg", "@scope/pkg", "", true},
		{"npm:", "", "", false},
		{"^1.0.0", "", "", false},
		// Synthetic: edges of the name and the specifier.
		{"npm:name@", "name", "", true},
		{" npm:@scope/pkg@^1 ", "@scope/pkg", "^1", true},
		{"npm:@", "", "", false},
		{"npm:@scope", "", "", false},
		{"npm:@1.0.0", "", "", false},
		{"npm:@/pkg@1", "", "", false},
		{"npm:@scope/@1", "", "", false},
		{"npm:/pkg", "", "", false},
		{"npm:a/b@1", "", "", false},
		{"npm:.hidden@1", "", "", false},
		{"npm: x@1", "", "", false},
		{"catalog:", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.spec, func(t *testing.T) {
			name, target, ok := ParseAlias(tt.spec)
			assert.Equal(t, tt.ok, ok)
			assert.Equal(t, tt.name, name)
			assert.Equal(t, tt.target, target)
		})
	}
}
