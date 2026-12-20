// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package pnpmlock

import (
	"errors"
	"fmt"
	"io"
	"maps"

	"gopkg.in/yaml.v3"
)

// Lockfile is a pnpm-lock.yaml with every lockfile document merged. pnpm 10
// writes an environment document ahead of the lockfile when the project pins
// its package manager; that document holds pnpm's own tooling, not the
// project's dependencies, and is not part of the Lockfile.
//
// Package and snapshot keys are as the lockfile writes them; ParsePackageKey
// splits one into a name and a version.
type Lockfile struct {
	// LockfileVersion is the lockfileVersion as written: a number in 5.x, a
	// string from 6 on. Version returns it as a number.
	LockfileVersion any
	// Importers are the workspace's projects, keyed by directory relative to
	// the lockfile ("." is the root). A single-project lockfile before 9,
	// which lists its dependencies at the top level, has the one importer ".".
	Importers map[string]Importer
	// Packages are the resolved packages. From lockfile 9 on they hold the
	// resolution only, and the dependency graph is in Snapshots.
	Packages map[string]Package
	// Snapshots are lockfile 9's dependency graph, keyed name@version with any
	// peer suffix.
	Snapshots map[string]Snapshot

	// environment holds the environment documents, read by the extractor for
	// their configuration dependencies.
	environment []*pnpmDocument
}

// Importer is one project of the workspace.
type Importer struct {
	Dependencies         map[string]ImporterDependency `yaml:"dependencies"`
	DevDependencies      map[string]ImporterDependency `yaml:"devDependencies"`
	OptionalDependencies map[string]ImporterDependency `yaml:"optionalDependencies"`
}

// ImporterDependency is a dependency as a project declares it: the specifier
// from its package.json and the version it resolved to. The version can
// carry a peer suffix ("18.2.0(react@18.2.0)") or be a link ("link:../a").
type ImporterDependency struct {
	Specifier string `yaml:"specifier"`
	Version   string `yaml:"version"`
}

// UnmarshalYAML accepts both shapes pnpm has written: {specifier, version}
// from lockfile 6 on, and a bare version string in 5.x.
func (d *ImporterDependency) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		d.Version = n.Value
		return nil
	}
	type plain ImporterDependency
	return n.Decode((*plain)(d))
}

// Package is one entry of the packages map.
type Package struct {
	// Name and Version are set when the key cannot carry them, as for a git
	// or tarball resolution.
	Name       string     `yaml:"name"`
	Version    string     `yaml:"version"`
	Resolution Resolution `yaml:"resolution"`
	// Dependencies and OptionalDependencies map a name to its resolved
	// version, in lockfiles before 9.
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
	Dev                  bool              `yaml:"dev"`
	Optional             bool              `yaml:"optional"`
	// RequiresBuild is set when the package runs an install script, in
	// lockfiles 5.x to 8. Lockfile 9 no longer writes it.
	RequiresBuild bool `yaml:"requiresBuild"`
}

// Resolution says where a package came from: an integrity hash for a
// registry package, a tarball URL, a git repository and commit, or a local
// directory.
type Resolution struct {
	Integrity string `yaml:"integrity"`
	Tarball   string `yaml:"tarball"`
	Repo      string `yaml:"repo"`
	Commit    string `yaml:"commit"`
	Type      string `yaml:"type"`
	Directory string `yaml:"directory"`
}

// Snapshot is one entry of lockfile 9's snapshots: what a resolved package
// depends on, name to resolved version.
type Snapshot struct {
	Dependencies         map[string]string `yaml:"dependencies"`
	OptionalDependencies map[string]string `yaml:"optionalDependencies"`
}

// pnpmDocument is one YAML document of a pnpm-lock.yaml.
type pnpmDocument struct {
	LockfileVersion any                    `yaml:"lockfileVersion"`
	Importers       map[string]docImporter `yaml:"importers"`
	Packages        map[string]Package     `yaml:"packages"`
	Snapshots       map[string]Snapshot    `yaml:"snapshots"`

	// A lockfile before 9 for a single project, not a workspace, has no
	// importers: the project's dependencies are at the top level.
	Dependencies         map[string]ImporterDependency `yaml:"dependencies"`
	DevDependencies      map[string]ImporterDependency `yaml:"devDependencies"`
	OptionalDependencies map[string]ImporterDependency `yaml:"optionalDependencies"`
}

// docImporter is an importer with the sections only an environment document
// has.
type docImporter struct {
	Importer                   `yaml:",inline"`
	ConfigDependencies         map[string]ImporterDependency `yaml:"configDependencies"`
	PackageManagerDependencies map[string]ImporterDependency `yaml:"packageManagerDependencies"`
}

// isEnvironment reports whether a document is pnpm's environment document:
// it has importers, and none of them declares anything but configuration and
// package manager dependencies. Both kinds of document carry lockfileVersion,
// packages and snapshots, so the importers are what tell them apart.
func (d *pnpmDocument) isEnvironment() bool {
	if len(d.Importers) == 0 {
		return false
	}
	for _, imp := range d.Importers {
		if len(imp.Dependencies) > 0 || len(imp.DevDependencies) > 0 || len(imp.OptionalDependencies) > 0 {
			return false
		}
	}
	return true
}

// ReadLockfile reads every YAML document of a pnpm-lock.yaml and merges the
// lockfile documents. A parse error in any document fails the file: reading
// only part of it is the failure this avoids, since decoding the first
// document of a pnpm 10 lockfile reads pnpm's environment and none of the
// project's dependencies.
func ReadLockfile(r io.Reader) (*Lockfile, error) {
	lock := &Lockfile{
		Importers: map[string]Importer{},
		Packages:  map[string]Package{},
		Snapshots: map[string]Snapshot{},
	}
	dec := yaml.NewDecoder(r)
	for {
		var doc pnpmDocument
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if doc.isEnvironment() {
			lock.environment = append(lock.environment, &doc)
			continue
		}
		if lock.LockfileVersion == nil {
			lock.LockfileVersion = doc.LockfileVersion
		}
		for dir, imp := range doc.Importers {
			lock.Importers[dir] = imp.Importer
		}
		if len(doc.Importers) == 0 && (len(doc.Dependencies) > 0 || len(doc.DevDependencies) > 0 || len(doc.OptionalDependencies) > 0) {
			lock.Importers["."] = Importer{
				Dependencies:         doc.Dependencies,
				DevDependencies:      doc.DevDependencies,
				OptionalDependencies: doc.OptionalDependencies,
			}
		}
		maps.Copy(lock.Packages, doc.Packages)
		maps.Copy(lock.Snapshots, doc.Snapshots)
	}
	return lock, nil
}

// Version returns the lockfile version as a number, or 0 when it is absent or
// cannot be read.
func (l *Lockfile) Version() float64 {
	switch v := l.LockfileVersion.(type) {
	case float64:
		return v
	case int:
		return float64(v)
	case string:
		var f float64
		if _, err := fmt.Sscanf(v, "%f", &f); err == nil {
			return f
		}
	}
	return 0
}
