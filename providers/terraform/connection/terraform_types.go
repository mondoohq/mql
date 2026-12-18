// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

type ModuleManifest struct {
	Records []Record `json:"Modules"`
}

// Record represents some metadata about an installed module
type Record struct {
	// Key is a unique identifier for this particular module
	Key string `json:"Key"`

	// SourceAddr indicates where the modules was loaded from
	SourceAddr string `json:"Source"`

	// Version is the exact version of the module
	Version string `json:"Version"`

	// Path to the directory where the module is stored
	Dir string `json:"Dir"`

	// ManifestDir is the root module directory whose modules.json holds this
	// record, relative to the scanned directory with forward slashes ("." for
	// the scanned directory itself). It is not part of the manifest.
	ManifestDir string `json:"-"`
}

type terraformAssetType int32

const (
	configurationfiles terraformAssetType = 0
	planfile           terraformAssetType = 1
	statefile          terraformAssetType = 2
)
