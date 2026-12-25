// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package installedjson

// installedJson represents a parsed vendor/composer/installed.json file.
type installedJson struct {
	Packages []installedPackage `json:"packages"`
	// Dev says whether the vendor directory was installed with require-dev
	// packages. Composer 2 writes it together with DevPackageNames; Composer 1
	// writes neither, and a file without them says nothing about scope.
	Dev *bool `json:"dev"`
	// DevPackageNames are the installed packages only require-dev pulled in.
	DevPackageNames *[]string `json:"dev-package-names"`

	// evidence is a list of file paths where the installed.json was found.
	evidence []string `json:"-"`
}

// installedPackage represents a single installed package entry.
type installedPackage struct {
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	License     []string `json:"license"`
	Description string   `json:"description"`
}
