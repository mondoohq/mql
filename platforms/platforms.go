// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package platforms holds the platforms that the providers of this repository
// can set on an asset, and finds the platform names and the families that a
// piece of MQL reads from the asset. A check on policy content uses the two
// to report a platform name or a family that no provider sets.
package platforms

import (
	_ "embed"
	"encoding/json"
	"os"
	"path/filepath"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// The generator of each provider writes resources/<provider>.platforms.json
// when the provider is built. This directive collects those files into
// platforms.json. A provider that is its own Go module is not part of this
// module, so its file is not available to a program that imports this module.
//
//go:generate go run ./gen

//go:embed platforms.json
var generated []byte

// All returns the platform lists of the providers of this repository.
func All() ([]plugin.PlatformList, error) {
	var lists []plugin.PlatformList
	err := json.Unmarshal(generated, &lists)
	return lists, err
}

// Read returns the platform lists of the providers in a directory. It reads
// each file <dir>/<provider>/resources/<provider>.platforms.json, in the
// order of the file paths.
func Read(dir string) ([]plugin.PlatformList, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*", "resources", "*.platforms.json"))
	if err != nil {
		return nil, err
	}

	lists := make([]plugin.PlatformList, len(files))
	for i, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, &lists[i]); err != nil {
			return nil, err
		}
	}
	return lists, nil
}

// Names returns the names of all the platforms in the lists.
func Names(lists []plugin.PlatformList) []string {
	var names []string
	for _, list := range lists {
		for _, platform := range list.Platforms {
			names = append(names, platform.Name)
		}
	}
	return names
}

// Families returns the families of all the platforms in the lists.
func Families(lists []plugin.PlatformList) []string {
	var families []string
	for _, list := range lists {
		for _, platform := range list.Platforms {
			families = append(families, platform.Family...)
		}
	}
	return families
}
