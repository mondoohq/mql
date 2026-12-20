// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package pnpmworkspace

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: n8n a2dc875f, pnpm-workspace.yaml, 2026-12-10. An excerpt: the
// packages list in full, and a few entries of the default catalog and of
// three named catalogs, with the values as written.
const n8nWorkspace = `
packages:
  - packages/*
  - packages/@n8n/*
  - packages/frontend/**
  - packages/modules/**
  - packages/extensions/**
  - packages/quality/**
  - scripts/experimental/*
  - '!packages/quality/testing/playwright/fixtures/community-packages/packages/**'

catalog:
  '@ai-sdk/anthropic': ^4.0.112
  typescript: 6.0.2
  zod: 3.25.76

catalogs:
  sentry:
    '@sentry/node': 11.8.0
  typescript:
    typescript: 7.0.2
  typescript-tooling:
    '@typescript/native': 'npm:typescript@7.0.2'
    typescript: 'npm:@typescript/typescript6@6.0.2'
`

func parse(t *testing.T, s string) *Workspace {
	t.Helper()
	w, err := Parse(strings.NewReader(s))
	require.NoError(t, err)
	return w
}

func TestResolveCatalog(t *testing.T) {
	w := parse(t, n8nWorkspace)
	tests := []struct {
		name, spec, want string
		ok               bool
	}{
		// Measured: references from n8n a2dc875f package.json files.
		{"@ai-sdk/anthropic", "catalog:", "^4.0.112", true},
		{"typescript", "catalog:typescript", "7.0.2", true},
		{"typescript", "catalog:typescript-tooling", "npm:@typescript/typescript6@6.0.2", true},
		{"@sentry/node", "catalog:sentry", "11.8.0", true},
		// Synthetic: the default catalog's explicit name, a package no catalog
		// lists, a catalog that does not exist, and a specifier that is not a
		// catalog reference.
		{"zod", "catalog:default", "3.25.76", true},
		{"left-pad", "catalog:", "", false},
		{"typescript", "catalog:missing", "", false},
		{"zod", "^3.0.0", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name+" "+tt.spec, func(t *testing.T) {
			got, ok := w.ResolveCatalog(tt.name, tt.spec)
			assert.Equal(t, tt.ok, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestResolveCatalogDefaultUnderCatalogs(t *testing.T) {
	// Synthetic: pnpm also reads the default catalog from catalogs.default;
	// no target showed this spelling.
	w := parse(t, "catalogs:\n  default:\n    react: ^18.2.0\n")
	got, ok := w.ResolveCatalog("react", "catalog:")
	assert.True(t, ok)
	assert.Equal(t, "^18.2.0", got)
}

func TestIncludes(t *testing.T) {
	w := parse(t, n8nWorkspace)
	tests := []struct {
		dir  string
		want bool
	}{
		// Measured: n8n a2dc875f project directories.
		{"packages/cli", true},
		{"packages/@n8n/api-types", true},
		{"packages/frontend/editor-ui", true},
		{".", true},
		// Synthetic: what each pattern must not select.
		{"packages/frontend", true}, // "**" matches zero segments
		{"packages/cli/src", false}, // "*" matches one segment
		{"scripts/experimental/a/b", false},
		{"docs", false},
		{"packages/quality/testing/playwright/fixtures/community-packages/packages/node-a", false},
		{"packages/quality/testing/playwright", true},
	}
	for _, tt := range tests {
		t.Run(tt.dir, func(t *testing.T) {
			assert.Equal(t, tt.want, w.Includes(tt.dir))
		})
	}
}

func TestParseEmpty(t *testing.T) {
	// Synthetic: an empty pnpm-workspace.yaml declares no projects but the root.
	w := parse(t, "")
	assert.True(t, w.Includes("."))
	assert.False(t, w.Includes("packages/a"))
}

func TestResolveCatalogEdges(t *testing.T) {
	// Synthetic: YAML reads unquoted versions as numbers; the text as written
	// must survive, "1.10" included.
	w := parse(t, "catalog:\n  zod: 3\n  a: 1.10\n")
	got, ok := w.ResolveCatalog("zod", "catalog:")
	assert.True(t, ok)
	assert.Equal(t, "3", got)
	got, ok = w.ResolveCatalog("a", " catalog: ")
	assert.True(t, ok)
	assert.Equal(t, "1.10", got)

	// Synthetic: a workspace without catalogs resolves nothing.
	empty := parse(t, "packages:\n  - packages/*\n")
	_, ok = empty.ResolveCatalog("zod", "catalog:")
	assert.False(t, ok)
	_, ok = empty.ResolveCatalog("zod", "catalog:named")
	assert.False(t, ok)
}

func TestIncludesPatternSpelling(t *testing.T) {
	// Synthetic: "./" prefixes and trailing slashes on either side, and an
	// empty pattern, which selects nothing but the root.
	w := parse(t, "packages:\n  - ./apps/*/\n  - ''\n")
	assert.True(t, w.Includes("apps/web"))
	assert.True(t, w.Includes("./apps/web/"))
	assert.False(t, w.Includes("apps"))
	assert.False(t, w.Includes("../apps/web"))
	assert.False(t, w.Includes("lib"))
}

func TestParseInvalid(t *testing.T) {
	// Synthetic: a packages field that is not a list, and bytes that are not
	// YAML, are errors rather than an empty workspace.
	for _, s := range []string{"packages: packages/*\n", "\x00\xff garbage: ["} {
		_, err := Parse(strings.NewReader(s))
		assert.Error(t, err, s)
	}
}
