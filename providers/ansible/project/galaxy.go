// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Requirements is a parsed Galaxy requirements.yml: the external roles and
// collections a project pulls in, with their sources and pinned versions.
type Requirements struct {
	Path        string
	Roles       []*GalaxyRole
	Collections []*GalaxyCollection
}

// GalaxyRole is an external role dependency.
type GalaxyRole struct {
	Name    string
	Src     string
	Version string
	SCM     string
}

// GalaxyCollection is an external collection dependency.
type GalaxyCollection struct {
	Name    string
	Version string
	Source  string
	Type    string
}

// requirementsFiles are the places a project declares Galaxy requirements.
// Projects often split them, for example roles in roles/requirements.yml and
// collections in collections/requirements.yml, so every file present counts.
var requirementsFiles = [][]string{
	{"requirements.yml"},
	{"requirements.yaml"},
	{"roles", "requirements.yml"},
	{"roles", "requirements.yaml"},
	{"collections", "requirements.yml"},
	{"collections", "requirements.yaml"},
}

// loadRequirements parses the project's Galaxy requirements files and merges
// their roles and collections. Path is the first file found. An entry that
// appears identically in more than one file is listed once; entries that
// differ (for example the same collection pinned to two versions) are all
// kept. Returns nil when no file is found or none parses.
func loadRequirements(root string) (*Requirements, error) {
	var req *Requirements
	seenRoles := map[GalaxyRole]bool{}
	seenCollections := map[GalaxyCollection]bool{}

	for _, parts := range requirementsFiles {
		path := filepath.Join(append([]string{root}, parts...)...)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		roles, collections, ok := parseRequirements(data)
		if !ok {
			// An unparseable requirements file should not abort the whole
			// project load; skip it, matching loadPlaybooks' skip behavior.
			continue
		}
		if req == nil {
			req = &Requirements{Path: path}
		}
		for _, r := range roles {
			if !seenRoles[*r] {
				seenRoles[*r] = true
				req.Roles = append(req.Roles, r)
			}
		}
		for _, c := range collections {
			if !seenCollections[*c] {
				seenCollections[*c] = true
				req.Collections = append(req.Collections, c)
			}
		}
	}
	return req, nil
}

// parseRequirements decodes one requirements file, either the keyed form
// (`roles:` and/or `collections:`) or the old bare list of roles. Entries are
// read from the YAML nodes so a version written as a number (`version: 1.10`)
// keeps its source text instead of becoming the float 1.1.
func parseRequirements(data []byte) ([]*GalaxyRole, []*GalaxyCollection, bool) {
	var roles []*GalaxyRole
	var collections []*GalaxyCollection

	var keyed struct {
		Roles       []yaml.Node `yaml:"roles"`
		Collections []yaml.Node `yaml:"collections"`
	}
	if err := yaml.Unmarshal(data, &keyed); err == nil && (keyed.Roles != nil || keyed.Collections != nil) {
		for i := range keyed.Roles {
			roles = append(roles, parseGalaxyRole(&keyed.Roles[i]))
		}
		for i := range keyed.Collections {
			collections = append(collections, parseGalaxyCollection(&keyed.Collections[i]))
		}
		return roles, collections, true
	}

	var list []yaml.Node
	if err := yaml.Unmarshal(data, &list); err != nil {
		return nil, nil, false
	}
	for i := range list {
		roles = append(roles, parseGalaxyRole(&list[i]))
	}
	return roles, collections, true
}

// galaxyEntry is the mapping form of a requirements entry. Each field keeps
// the scalar as written.
type galaxyEntry struct {
	Name    sourceText `yaml:"name"`
	Src     sourceText `yaml:"src"`
	Version sourceText `yaml:"version"`
	SCM     sourceText `yaml:"scm"`
	Source  sourceText `yaml:"source"`
	Type    sourceText `yaml:"type"`
}

// sourceText is a YAML scalar kept exactly as written, so `7`, `2.1` and
// `1.10` stay the strings they are in the file. A null, a mapping or a list
// leaves it empty.
type sourceText string

func (s *sourceText) UnmarshalYAML(node *yaml.Node) error {
	*s = ""
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	if node.Kind == yaml.ScalarNode && node.Tag != "!!null" {
		*s = sourceText(node.Value)
	}
	return nil
}

// decodeGalaxyEntry reads a requirements entry: a bare scalar (the name) or a
// mapping. The second result is false for any other shape.
func decodeGalaxyEntry(node *yaml.Node) (string, *galaxyEntry, bool) {
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if node.Tag == "!!null" {
			return "", nil, false
		}
		return node.Value, nil, true
	case yaml.MappingNode:
		var e galaxyEntry
		if err := node.Decode(&e); err != nil {
			return "", nil, false
		}
		return "", &e, true
	}
	return "", nil, false
}

// parseGalaxyRole normalizes a role entry, which may be a bare string (the role
// name) or a mapping with src/name/version/scm keys.
func parseGalaxyRole(node *yaml.Node) *GalaxyRole {
	name, e, ok := decodeGalaxyEntry(node)
	switch {
	case !ok:
		return &GalaxyRole{}
	case e == nil:
		return &GalaxyRole{Name: name, Src: name}
	}
	role := &GalaxyRole{
		Name:    string(e.Name),
		Src:     string(e.Src),
		Version: string(e.Version),
		SCM:     string(e.SCM),
	}
	if role.Name == "" {
		role.Name = role.Src
	}
	return role
}

// parseGalaxyCollection normalizes a collection entry, which may be a bare
// string (the collection name) or a mapping with name/version/source/type keys.
func parseGalaxyCollection(node *yaml.Node) *GalaxyCollection {
	name, e, ok := decodeGalaxyEntry(node)
	switch {
	case !ok:
		return &GalaxyCollection{}
	case e == nil:
		return &GalaxyCollection{Name: name}
	}
	return &GalaxyCollection{
		Name:    string(e.Name),
		Version: string(e.Version),
		Source:  string(e.Source),
		Type:    string(e.Type),
	}
}
