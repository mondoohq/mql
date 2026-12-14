// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"gopkg.in/yaml.v3"
)

// VendoredCollection is a collection actually installed into the project under
// collections/ansible_collections/, as opposed to merely declared in
// requirements.yml. Comparing the two reveals drift between intended and
// installed dependencies.
type VendoredCollection struct {
	Namespace string
	Name      string // fully qualified "namespace.name"
	Version   string
	Path      string
}

// Manifest is the project's own galaxy.yml, present when the project is itself
// an Ansible collection.
type Manifest struct {
	Path          string
	Namespace     string
	Name          string
	Version       string
	Description   string
	Authors       []string
	License       []string
	LicenseFile   string
	Repository    string
	Homepage      string
	Issues        string
	Documentation string
	Tags          []string
	// Dependencies maps each required collection to its version range.
	Dependencies map[string]string
	BuildIgnore  []string
}

// loadVendoredCollections scans collections/ansible_collections/<ns>/<name>/ for
// installed collections, reading each one's version from its galaxy.yml or
// MANIFEST.json.
func loadVendoredCollections(root string) ([]*VendoredCollection, error) {
	base := filepath.Join(root, "collections", "ansible_collections")
	namespaces, err := os.ReadDir(base)
	if err != nil {
		return nil, nil // no vendored collections is normal
	}

	var collections []*VendoredCollection
	for _, ns := range namespaces {
		if !ns.IsDir() {
			continue
		}
		names, err := os.ReadDir(filepath.Join(base, ns.Name()))
		if err != nil {
			continue
		}
		for _, name := range names {
			if !name.IsDir() {
				continue
			}
			path := filepath.Join(base, ns.Name(), name.Name())
			collections = append(collections, &VendoredCollection{
				Namespace: ns.Name(),
				Name:      ns.Name() + "." + name.Name(),
				Version:   readCollectionVersion(path),
				Path:      path,
			})
		}
	}

	sort.Slice(collections, func(i, j int) bool { return collections[i].Name < collections[j].Name })
	return collections, nil
}

// readCollectionVersion reads an installed collection's version from its
// galaxy.yml, falling back to the MANIFEST.json written by ansible-galaxy.
func readCollectionVersion(path string) string {
	if data, err := os.ReadFile(filepath.Join(path, "galaxy.yml")); err == nil {
		var g struct {
			Version string `yaml:"version"`
		}
		if yaml.Unmarshal(data, &g) == nil && g.Version != "" {
			return g.Version
		}
	}
	if data, err := os.ReadFile(filepath.Join(path, "MANIFEST.json")); err == nil {
		var m struct {
			CollectionInfo struct {
				Version string `json:"version"`
			} `json:"collection_info"`
		}
		if json.Unmarshal(data, &m) == nil {
			return m.CollectionInfo.Version
		}
	}
	return ""
}

// rawManifest is galaxy.yml as written. Keys whose shape varies between real
// files (a single license string or a list, version ranges written as numbers)
// are decoded into any and normalized afterwards.
type rawManifest struct {
	Namespace     string                `yaml:"namespace"`
	Name          string                `yaml:"name"`
	Version       string                `yaml:"version"`
	Description   string                `yaml:"description"`
	Authors       any                   `yaml:"authors"`
	License       any                   `yaml:"license"`
	LicenseFile   string                `yaml:"license_file"`
	Repository    string                `yaml:"repository"`
	Homepage      string                `yaml:"homepage"`
	Issues        string                `yaml:"issues"`
	Documentation string                `yaml:"documentation"`
	Tags          any                   `yaml:"tags"`
	Dependencies  map[string]sourceText `yaml:"dependencies"`
	BuildIgnore   any                   `yaml:"build_ignore"`
}

// loadManifest reads a galaxy.yml at the project root, which marks the project
// itself as a collection. Returns nil when absent or not a collection manifest
// (no namespace and no name), and an error when the file does not parse.
func loadManifest(root string) (*Manifest, error) {
	path := filepath.Join(root, "galaxy.yml")
	data, ok := readProjectFile(root, path)
	if !ok {
		return nil, nil
	}
	m, err := decodeManifest(data)
	if err != nil {
		return nil, fmt.Errorf("cannot parse %s: %w", path, err)
	}
	if m == nil {
		return nil, nil
	}
	m.Path = path
	return m, nil
}

// decodeManifest decodes galaxy.yml content. It returns nil, nil for a file
// that parses but carries neither a namespace nor a name.
func decodeManifest(data []byte) (*Manifest, error) {
	var g rawManifest
	if err := yaml.Unmarshal(data, &g); err != nil {
		return nil, err
	}
	if g.Namespace == "" && g.Name == "" {
		return nil, nil
	}
	m := &Manifest{
		Namespace:     g.Namespace,
		Name:          g.Name,
		Version:       g.Version,
		Description:   g.Description,
		Authors:       stringList(g.Authors),
		License:       stringList(g.License),
		LicenseFile:   g.LicenseFile,
		Repository:    g.Repository,
		Homepage:      g.Homepage,
		Issues:        g.Issues,
		Documentation: g.Documentation,
		Tags:          stringList(g.Tags),
		BuildIgnore:   stringList(g.BuildIgnore),
	}
	if len(g.Dependencies) > 0 {
		m.Dependencies = make(map[string]string, len(g.Dependencies))
		for name, v := range g.Dependencies {
			m.Dependencies[name] = string(v)
		}
	}
	return m, nil
}

// loadRequiresAnsible reads requires_ansible from meta/runtime.yml, the
// ansible-core version range a collection supports. Returns nil when the file
// or the key is absent, and an error when the file does not parse.
func loadRequiresAnsible(root string) (*string, error) {
	path := filepath.Join(root, "meta", "runtime.yml")
	data, ok := readProjectFile(root, path)
	if !ok {
		path = filepath.Join(root, "meta", "runtime.yaml")
		if data, ok = readProjectFile(root, path); !ok {
			return nil, nil
		}
	}
	v, err := decodeRequiresAnsible(data)
	if err != nil {
		return nil, fmt.Errorf("cannot parse %s: %w", path, err)
	}
	return v, nil
}

func decodeRequiresAnsible(data []byte) (*string, error) {
	var rt struct {
		RequiresAnsible *string `yaml:"requires_ansible"`
	}
	if err := yaml.Unmarshal(data, &rt); err != nil {
		return nil, err
	}
	return rt.RequiresAnsible, nil
}
