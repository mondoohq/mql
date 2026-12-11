// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package pnpmworkspace reads pnpm-workspace.yaml: which directories are
// projects of the workspace, and the catalogs that "catalog:" dependency
// specifiers resolve against.
//
// See https://pnpm.io/pnpm-workspace_yaml and https://pnpm.io/catalogs.
package pnpmworkspace

import (
	"io"
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

// Workspace is the part of a pnpm-workspace.yaml that says what a package.json
// in the workspace means.
type Workspace struct {
	// Packages are the glob patterns that select the workspace's projects,
	// relative to the directory of pnpm-workspace.yaml. A pattern starting
	// with "!" excludes what it matches.
	Packages []string `yaml:"packages"`
	// Catalog is the default catalog: package name to specifier.
	Catalog map[string]string `yaml:"catalog"`
	// Catalogs are the named catalogs: catalog name to package name to
	// specifier. "default" is the default catalog's other spelling.
	Catalogs map[string]map[string]string `yaml:"catalogs"`
}

// Parse reads a pnpm-workspace.yaml. An empty file is an empty workspace.
func Parse(r io.Reader) (*Workspace, error) {
	var w Workspace
	if err := yaml.NewDecoder(r).Decode(&w); err != nil && err != io.EOF {
		return nil, err
	}
	return &w, nil
}

// ResolveCatalog returns the specifier that a "catalog:" reference to the
// package name stands for. "catalog:" and "catalog:default" use the default
// catalog, which pnpm reads from either `catalog` or `catalogs.default`;
// "catalog:<name>" uses that named catalog. ok is false when specifier is not
// a catalog reference or the catalog has no entry for the package; pnpm
// refuses to install in that case.
//
// The result can itself be any specifier a package.json allows, such as a
// range or an npm alias ("npm:typescript@7.0.2").
func (w *Workspace) ResolveCatalog(name, specifier string) (string, bool) {
	catalog, found := strings.CutPrefix(strings.TrimSpace(specifier), "catalog:")
	if !found {
		return "", false
	}
	if catalog == "" || catalog == "default" {
		if v, ok := w.Catalog[name]; ok {
			return v, true
		}
		v, ok := w.Catalogs["default"][name]
		return v, ok
	}
	v, ok := w.Catalogs[catalog][name]
	return v, ok
}

// Includes reports whether the directory dir, relative to the workspace root
// and "/"-separated, is a project of the workspace. The root itself always is.
// Patterns apply in order, so a later "!" pattern excludes what an earlier one
// included, as pnpm applies them.
//
// A pattern selects directories holding a package.json: "*" matches one path
// segment and "**" any number of them, none included, so "packages/**"
// selects "packages" too.
func (w *Workspace) Includes(dir string) bool {
	dir = path.Clean(strings.TrimPrefix(dir, "./"))
	if dir == "." {
		return true
	}
	included := false
	for _, p := range w.Packages {
		p = strings.TrimSpace(p)
		negated := strings.HasPrefix(p, "!")
		p = path.Clean(strings.TrimPrefix(strings.TrimPrefix(p, "!"), "./"))
		if matchSegments(strings.Split(p, "/"), strings.Split(dir, "/")) {
			included = !negated
		}
	}
	return included
}

// matchSegments matches a path against a glob one segment at a time, with
// "**" standing for zero or more segments.
func matchSegments(pattern, segments []string) bool {
	for len(pattern) > 0 {
		if pattern[0] == "**" {
			for i := 0; i <= len(segments); i++ {
				if matchSegments(pattern[1:], segments[i:]) {
					return true
				}
			}
			return false
		}
		if len(segments) == 0 {
			return false
		}
		if ok, err := path.Match(pattern[0], segments[0]); err != nil || !ok {
			return false
		}
		pattern, segments = pattern[1:], segments[1:]
	}
	return len(segments) == 0
}
