// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package installedjson

import (
	"encoding/json"
	"io"
	"strings"

	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/providers/os/resources/languages/php"
)

var (
	_ languages.Extractor = (*Extractor)(nil)
	_ languages.Bom       = (*installedJson)(nil)
)

// Extractor parses vendor/composer/installed.json files.
type Extractor struct{}

func (e *Extractor) Name() string {
	return "installedjson"
}

func (e *Extractor) Parse(r io.Reader, filename string) (languages.Bom, error) {
	var ij installedJson
	if err := json.NewDecoder(r).Decode(&ij); err != nil {
		return nil, err
	}

	if filename != "" {
		ij.evidence = append(ij.evidence, filename)
	}

	return &ij, nil
}

// Root returns nil — installed.json does not describe the root project.
func (ij *installedJson) Root() *languages.Package {
	return nil
}

// Direct returns nil — installed.json lists every installed package in one set
// and does not say which the project requires itself.
func (ij *installedJson) Direct() languages.Packages {
	return nil
}

// Transitive returns all installed packages.
func (ij *installedJson) Transitive() languages.Packages {
	var packages languages.Packages
	devNames := ij.devPackageNames()
	for _, pkg := range ij.Packages {
		packages = append(packages, &languages.Package{
			Name:    pkg.Name,
			Version: pkg.Version,
			// installed.json records the license as an array, which means a
			// choice among them; LicenseExpression renders that as SPDX.
			License:      languages.LicenseExpression(pkg.License),
			Description:  pkg.Description,
			Purl:         php.NewPackageUrl(pkg.Name, pkg.Version),
			Cpes:         php.NewCpes(pkg.Name, pkg.Version),
			EvidenceList: php.NewEvidenceList(ij.evidence),
			Scope:        ij.scopeOf(pkg.Name, devNames),
		})
	}
	return packages
}

// devPackageNames indexes "dev-package-names", lower-cased because Composer
// package names are case-insensitive. Nil when the file does not carry the key.
func (ij *installedJson) devPackageNames() map[string]bool {
	if ij.DevPackageNames == nil {
		return nil
	}
	names := make(map[string]bool, len(*ij.DevPackageNames))
	for _, name := range *ij.DevPackageNames {
		names[strings.ToLower(name)] = true
	}
	return names
}

// scopeOf returns the scope installed.json states for a package: dev when
// "dev-package-names" lists it, prod when the key is there and does not. A file
// without the key (Composer 1) does not separate the two, so the scope is empty.
func (ij *installedJson) scopeOf(name string, devNames map[string]bool) string {
	if devNames == nil {
		return ""
	}
	if devNames[strings.ToLower(name)] {
		return languages.PackageScopeDev
	}
	return languages.PackageScopeProd
}
