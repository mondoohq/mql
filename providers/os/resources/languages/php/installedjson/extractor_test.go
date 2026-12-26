// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package installedjson

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/languages"
)

func TestInstalledJsonExtractor(t *testing.T) {
	f, err := os.Open("./testdata/simple.installed.json")
	require.NoError(t, err)
	defer f.Close()

	info, err := (&Extractor{}).Parse(f, "vendor/composer/installed.json")
	require.NoError(t, err)

	assert.Nil(t, info.Root())
	assert.Nil(t, info.Direct())

	transitive := info.Transitive()
	assert.Equal(t, 3, len(transitive))

	p := transitive.Find("monolog/monolog")
	require.NotNil(t, p)
	assert.Equal(t, "3.5.0", p.Version)
	assert.Equal(t, "pkg:composer/monolog/monolog@3.5.0", p.Purl)

	p = transitive.Find("symfony/console")
	require.NotNil(t, p)
	assert.Equal(t, "v6.4.1", p.Version)

	// The fixture has no "dev-package-names", so it says nothing about scope.
	for _, p := range transitive {
		assert.Empty(t, p.Scope, p.Name)
		assert.Nil(t, p.Direct, p.Name)
	}
}

// Composer 2 writes "dev-package-names", the installed packages that only
// require-dev pulled in. A package it lists is development scope and every
// other one production scope, also when the list is empty.
func TestInstalledJsonScope(t *testing.T) {
	parse := func(t *testing.T, doc string) languages.Packages {
		t.Helper()
		info, err := (&Extractor{}).Parse(strings.NewReader(doc), "vendor/composer/installed.json")
		require.NoError(t, err)
		return info.Transitive()
	}

	pkgs := parse(t, `{
  "packages": [
    {"name": "monolog/monolog", "version": "3.5.0"},
    {"name": "phpunit/phpunit", "version": "10.5.5"}
  ],
  "dev": true,
  "dev-package-names": ["PHPUnit/phpunit"]
}`)
	assert.Equal(t, languages.PackageScopeProd, pkgs.Find("monolog/monolog").Scope)
	assert.Equal(t, languages.PackageScopeDev, pkgs.Find("phpunit/phpunit").Scope)
	assert.Nil(t, pkgs.Find("monolog/monolog").Direct)

	pkgs = parse(t, `{
  "packages": [{"name": "monolog/monolog", "version": "3.5.0"}],
  "dev": false,
  "dev-package-names": []
}`)
	assert.Equal(t, languages.PackageScopeProd, pkgs.Find("monolog/monolog").Scope)
}

// TestInstalledJsonLicense pins that the license installed.json states reaches
// the package. Same defect as composer.lock: the parser read the field and the
// extractor dropped it.
func TestInstalledJsonLicense(t *testing.T) {
	f, err := os.Open("./testdata/simple.installed.json")
	require.NoError(t, err)
	defer f.Close()

	info, err := (&Extractor{}).Parse(f, "path/to/installed.json")
	require.NoError(t, err)

	transitive := info.Transitive()
	for name, want := range map[string]string{
		"monolog/monolog": "MIT",
		"symfony/console": "MIT",
		"psr/log":         "MIT",
	} {
		p := transitive.Find(name)
		require.NotNil(t, p, name)
		assert.Equal(t, want, p.License, name)
	}
}
