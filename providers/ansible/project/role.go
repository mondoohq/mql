// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"go.mondoo.com/mql/providers/ansible/play"
	"gopkg.in/yaml.v3"
)

// Role is a parsed roles/<name>/ tree.
type Role struct {
	Name            string
	Path            string
	Tasks           []*play.Task
	Handlers        []*play.Handler
	Defaults        map[string]any
	Vars            map[string]any
	Meta            *RoleMeta
	ArgumentSpecs   map[string]any // entrypoint argument specs from meta/argument_specs.yml
	Templates       []string
	Files           []string
	DependencyNames []string // role names from meta/main.yml, resolved to typed refs at the resource layer
	// MoleculeScenarios are the Molecule scenarios under the role's molecule/
	// directory, where `molecule init` puts them for a standalone role.
	MoleculeScenarios []string

	// Errors from role files that exist but do not decode. Each is reported
	// on the field the file feeds, so one malformed file neither hides the
	// role nor the rest of its files.
	TasksErr    error
	HandlersErr error
	DefaultsErr error
	VarsErr     error
	MetaErr     error
}

// RoleMeta is the parsed meta/main.yml of a role.
type RoleMeta struct {
	MinAnsibleVersion string
	GalaxyInfo        map[string]any
	Dependencies      []string
}

// loadRoles loads every immediate subdirectory of rolesDir as a role.
func loadRoles(rolesDir string) ([]*Role, error) {
	entries, err := os.ReadDir(rolesDir)
	if err != nil {
		return []*Role{}, nil // no roles/ directory is normal
	}

	roles := []*Role{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		roles = append(roles, loadRole(e.Name(), filepath.Join(rolesDir, e.Name())))
	}
	return roles, nil
}

// loadRole parses a role directory. A file that exists but does not decode
// (for example a duplicate mapping key, which yaml.v3 rejects) is recorded in
// the matching *Err field instead of dropping the role.
func loadRole(name, path string) *Role {
	role := &Role{Name: name, Path: path}

	if data, p := readMainFile(path, "tasks"); data != nil {
		tasks, err := play.DecodeTaskList(data)
		if err != nil {
			role.TasksErr = parseError(p, err)
		} else {
			role.Tasks = tasks
		}
	}

	if data, p := readMainFile(path, "handlers"); data != nil {
		handlers, err := play.DecodeHandlerList(data)
		if err != nil {
			role.HandlersErr = parseError(p, err)
		} else {
			role.Handlers = handlers
		}
	}

	if data, p := readMainFile(path, "defaults"); data != nil {
		if err := yaml.Unmarshal(data, &role.Defaults); err != nil {
			role.Defaults = nil
			role.DefaultsErr = parseError(p, err)
		}
	}

	if data, p := readMainFile(path, "vars"); data != nil {
		if err := yaml.Unmarshal(data, &role.Vars); err != nil {
			role.Vars = nil
			role.VarsErr = parseError(p, err)
		}
	}

	if data, p := readMainFile(path, "meta"); data != nil {
		meta, err := decodeRoleMeta(data)
		if err != nil {
			role.MetaErr = parseError(p, err)
		} else {
			role.Meta = meta
			role.DependencyNames = meta.Dependencies
		}
	}

	if specs := readArgumentSpecs(path); specs != nil {
		role.ArgumentSpecs = specs
	}

	role.Templates = listDirFiles(filepath.Join(path, "templates"))
	role.Files = listDirFiles(filepath.Join(path, "files"))
	role.MoleculeScenarios = loadMoleculeScenarios(path)

	return role
}

// parseError names the file that failed to decode.
func parseError(path string, err error) error {
	return fmt.Errorf("cannot parse %s: %w", path, err)
}

// readArgumentSpecs parses a role's meta/argument_specs.yml and returns the
// per-entrypoint specs (the value of the top-level `argument_specs` key).
func readArgumentSpecs(rolePath string) map[string]any {
	p := firstExisting(
		filepath.Join(rolePath, "meta", "argument_specs.yml"),
		filepath.Join(rolePath, "meta", "argument_specs.yaml"),
	)
	if p == "" {
		return nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var doc struct {
		ArgumentSpecs map[string]any `yaml:"argument_specs"`
	}
	if yaml.Unmarshal(data, &doc) != nil {
		return nil
	}
	return doc.ArgumentSpecs
}

// readMainFile reads <rolePath>/<subdir>/main.yml (or .yaml) and returns its
// contents and path, or nil when neither exists.
func readMainFile(rolePath, subdir string) ([]byte, string) {
	p := firstExisting(
		filepath.Join(rolePath, subdir, "main.yml"),
		filepath.Join(rolePath, subdir, "main.yaml"),
	)
	if p == "" {
		return nil, ""
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, ""
	}
	return data, p
}

type rawRoleMeta struct {
	GalaxyInfo        map[string]any `yaml:"galaxy_info"`
	MinAnsibleVersion string         `yaml:"min_ansible_version"`
	Dependencies      []any          `yaml:"dependencies"`
}

// rawGalaxyVersion reads galaxy_info.min_ansible_version as written. Decoded
// into a map, an unquoted `2.9` becomes a float (and `2.10` becomes 2.1), so
// it is decoded into a string field, which keeps the source text.
type rawGalaxyVersion struct {
	GalaxyInfo struct {
		MinAnsibleVersion string `yaml:"min_ansible_version"`
	} `yaml:"galaxy_info"`
}

func decodeRoleMeta(data []byte) (*RoleMeta, error) {
	var raw rawRoleMeta
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	meta := &RoleMeta{
		GalaxyInfo:        raw.GalaxyInfo,
		MinAnsibleVersion: raw.MinAnsibleVersion,
	}
	// min_ansible_version historically lived under galaxy_info.
	if meta.MinAnsibleVersion == "" && raw.GalaxyInfo != nil {
		var gv rawGalaxyVersion
		if yaml.Unmarshal(data, &gv) == nil {
			meta.MinAnsibleVersion = gv.GalaxyInfo.MinAnsibleVersion
		}
	}

	for _, dep := range raw.Dependencies {
		if name := roleRefName(dep); name != "" {
			meta.Dependencies = append(meta.Dependencies, name)
		}
	}
	return meta, nil
}

// roleRefName extracts the role name from a meta dependency entry, which can be
// a bare string or a mapping keyed by `role` or `name`.
func roleRefName(dep any) string {
	switch v := dep.(type) {
	case string:
		return v
	case map[string]any:
		if r, ok := v["role"].(string); ok {
			return r
		}
		if r, ok := v["name"].(string); ok {
			return r
		}
	}
	return ""
}

// listDirFiles returns the relative paths of all files under dir (recursively),
// sorted for stable output. Returns nil when dir does not exist.
func listDirFiles(dir string) []string {
	var files []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if rel, relErr := filepath.Rel(dir, p); relErr == nil {
			files = append(files, rel)
		}
		return nil
	})
	sort.Strings(files)
	return files
}
