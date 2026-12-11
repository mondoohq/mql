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
// (`roles:` and/or `collections:`) or the old bare list of roles.
func parseRequirements(data []byte) ([]*GalaxyRole, []*GalaxyCollection, bool) {
	var roles []*GalaxyRole
	var collections []*GalaxyCollection

	var keyed struct {
		Roles       []any `yaml:"roles"`
		Collections []any `yaml:"collections"`
	}
	if err := yaml.Unmarshal(data, &keyed); err == nil && (keyed.Roles != nil || keyed.Collections != nil) {
		for _, r := range keyed.Roles {
			roles = append(roles, parseGalaxyRole(r))
		}
		for _, c := range keyed.Collections {
			collections = append(collections, parseGalaxyCollection(c))
		}
		return roles, collections, true
	}

	var list []any
	if err := yaml.Unmarshal(data, &list); err != nil {
		return nil, nil, false
	}
	for _, r := range list {
		roles = append(roles, parseGalaxyRole(r))
	}
	return roles, collections, true
}

// parseGalaxyRole normalizes a role entry, which may be a bare string (the role
// name) or a mapping with src/name/version/scm keys.
func parseGalaxyRole(entry any) *GalaxyRole {
	switch v := entry.(type) {
	case string:
		return &GalaxyRole{Name: v, Src: v}
	case map[string]any:
		role := &GalaxyRole{
			Name:    stringField(v, "name"),
			Src:     stringField(v, "src"),
			Version: stringField(v, "version"),
			SCM:     stringField(v, "scm"),
		}
		if role.Name == "" {
			role.Name = role.Src
		}
		return role
	}
	return &GalaxyRole{}
}

// parseGalaxyCollection normalizes a collection entry, which may be a bare
// string (the collection name) or a mapping with name/version/source/type keys.
func parseGalaxyCollection(entry any) *GalaxyCollection {
	switch v := entry.(type) {
	case string:
		return &GalaxyCollection{Name: v}
	case map[string]any:
		return &GalaxyCollection{
			Name:    stringField(v, "name"),
			Version: stringField(v, "version"),
			Source:  stringField(v, "source"),
			Type:    stringField(v, "type"),
		}
	}
	return &GalaxyCollection{}
}

func stringField(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return v
	}
	return ""
}
