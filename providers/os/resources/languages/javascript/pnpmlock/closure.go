// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package pnpmlock

import (
	"path"
	"sort"
	"strings"
)

// ResolvedPackage is one package of an importer's closure.
type ResolvedPackage struct {
	// Key is the package's key in Packages, and from lockfile 9 on in
	// Snapshots, with any peer suffix.
	Key string
	// Name and Version are what Identify returns for Key. Version is empty
	// for a git or tarball package whose entry states none.
	Name    string
	Version string
	// Unresolved is set when Key is not in Packages or Snapshots, as in a
	// hand-edited or partially merged lockfile. Name and Version are then
	// what Key itself states, and the package's own dependencies are
	// unknown, so Closure walks no further from it.
	Unresolved bool
}

// DependencyKey returns the Packages key (Snapshots key, from lockfile 9 on)
// of the package a dependency resolved to. name is the dependency's name and
// ref the value an importer or package entry gives it: a version, possibly
// with a peer suffix ("18.2.0(react@18.2.0)", "18.2.0_react@18.2.0" in 5.x),
// the key of an aliased package, or a location such as a git or tarball URL
// or a file: path.
//
// A link: value names another importer, not a package, and returns "".
func (l *Lockfile) DependencyKey(name, ref string) string {
	if name == "" || ref == "" || strings.HasPrefix(ref, "link:") {
		return ""
	}

	// The key the lockfile version writes, and the other shape, tried when
	// the first is not in the lockfile.
	var built string
	refIsKey := false
	ver := l.Version()
	if ver >= 9 {
		// name@ref, unless ref already names a package (an alias,
		// "string-width@4.2.3"). A location can hold an "@", as the user
		// of git+ssh://git@host does, but always after a ":".
		built = name + "@" + ref
		refIsKey = !isLocation(ref) && strings.IndexByte(withoutPeers(ref)[1:], '@') >= 0
	} else {
		// /name/ref in 5.x, /name@ref from 6 on, unless ref is a key itself:
		// an alias ("/string-width@4.2.3") or a location, which is its own
		// key ("github.com/org/repo/<commit>", "file:../a").
		sep := "@"
		if ver < 6 {
			sep = "/"
		}
		built = "/" + name + sep + ref
		refIsKey = strings.HasPrefix(ref, "/") || isLocation(ref) || strings.Contains(withoutPeers(ref), "/")
	}

	first, second := built, ref
	if refIsKey {
		first, second = ref, built
	}
	if !l.has(first) && l.has(second) {
		return second
	}
	return first
}

// Identify returns the name and version of the package a Packages or
// Snapshots key names. The version has no peer suffix. A git or tarball
// package's version is the one its entry states, and empty when it states
// none. Both are empty when the key names no package.
func (l *Lockfile) Identify(key string) (name, version string) {
	ver := l.Version()
	name, version, ok := ParsePackageKey(key, ver)
	// Before lockfile 9, a key that does not start with "/" is a location,
	// such as github.com/org/repo/<commit>, and holds no name.
	if !ok || (ver < 9 && !strings.HasPrefix(key, "/")) {
		name, version = "", ""
	}
	if isURLResolution(version) {
		version = ""
	}
	entry, found := l.Packages[key]
	if !found {
		// A lockfile 9 snapshot key carries a peer suffix its package key
		// does not.
		entry = l.Packages[withoutPeers(key)]
	}
	if entry.Name != "" {
		name = entry.Name
	}
	if entry.Version != "" {
		version = entry.Version
	}
	if name == "" {
		return "", ""
	}
	return name, version
}

// Closure returns every package an importer installs: its dependencies and
// optional dependencies, its dev dependencies when includeDev is set, and
// what those depend on, in turn. A link: dependency on another importer of
// the workspace adds that importer's dependencies and optional dependencies.
// The packages are sorted by key. A dependency whose package is not in the
// lockfile is still installed by the name and version its key states: it is
// kept, marked Unresolved, as long as the key names a package. Closure
// returns nil for an importer the lockfile does not have.
func (l *Lockfile) Closure(importer string, includeDev bool) []ResolvedPackage {
	root, ok := l.Importers[importer]
	if !ok {
		return nil
	}

	type dep struct{ name, ref, from string }
	var queue []dep
	addImporter := func(dir string, imp Importer, dev bool) {
		for _, deps := range []map[string]ImporterDependency{imp.Dependencies, imp.OptionalDependencies} {
			for name, d := range deps {
				queue = append(queue, dep{name, d.Version, dir})
			}
		}
		if dev {
			for name, d := range imp.DevDependencies {
				queue = append(queue, dep{name, d.Version, dir})
			}
		}
	}
	addImporter(importer, root, includeDev)

	visitedImporters := map[string]bool{importer: true}
	seen := map[string]bool{}
	var out []ResolvedPackage
	for len(queue) > 0 {
		d := queue[0]
		queue = queue[1:]

		if rel, ok := strings.CutPrefix(d.ref, "link:"); ok {
			dir := path.Join(d.from, rel)
			if imp, ok := l.Importers[dir]; ok && !visitedImporters[dir] {
				visitedImporters[dir] = true
				addImporter(dir, imp, false)
			}
			continue
		}

		key := l.DependencyKey(d.name, d.ref)
		if key == "" || seen[key] {
			continue
		}
		seen[key] = true
		name, version := l.Identify(key)
		if !l.has(key) {
			// Its key still names the package and version installed, but
			// not what that package depends on.
			if name != "" {
				out = append(out, ResolvedPackage{Key: key, Name: name, Version: version, Unresolved: true})
			}
			continue
		}
		out = append(out, ResolvedPackage{Key: key, Name: name, Version: version})

		for _, deps := range l.dependenciesOf(key) {
			for name, ref := range deps {
				// Only an importer's link: names another importer.
				if !strings.HasPrefix(ref, "link:") {
					queue = append(queue, dep{name, ref, ""})
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out
}

// dependenciesOf returns what a package depends on, name to value: its
// snapshot's dependencies from lockfile 9 on, its package entry's before.
func (l *Lockfile) dependenciesOf(key string) []map[string]string {
	if snap, ok := l.Snapshots[key]; ok {
		return []map[string]string{snap.Dependencies, snap.OptionalDependencies}
	}
	if entry, ok := l.Packages[key]; ok {
		return []map[string]string{entry.Dependencies, entry.OptionalDependencies}
	}
	return nil
}

// has reports whether key names a package of the lockfile.
func (l *Lockfile) has(key string) bool {
	if _, ok := l.Snapshots[key]; ok {
		return true
	}
	_, ok := l.Packages[key]
	return ok
}

// isLocation reports whether a dependency value is a location, such as a git
// or tarball URL or a file: path, rather than a version or a key: a ":"
// appears before its first "@".
func isLocation(ref string) bool {
	colon := strings.IndexByte(ref, ':')
	if colon < 0 {
		return false
	}
	at := strings.IndexByte(ref, '@')
	return at < 0 || colon < at
}

// withoutPeers cuts a key or version's parenthesized peer suffix.
func withoutPeers(s string) string {
	if i := strings.IndexByte(s, '('); i > 0 {
		return s[:i]
	}
	return s
}
