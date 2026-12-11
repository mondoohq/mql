// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package pnpmlock

import (
	"errors"
	"io"
	"maps"
	"strings"

	"github.com/package-url/packageurl-go"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/providers/os/resources/languages/javascript"
	"gopkg.in/yaml.v3"
)

var (
	_ languages.Extractor = (*Extractor)(nil)
	_ languages.Bom       = (*pnpmLock)(nil)
)

// Extractor parses pnpm-lock.yaml files to extract npm package dependencies.
type Extractor struct{}

func (e *Extractor) Name() string {
	return "pnpmlock"
}

// Parse reads every YAML document of the file. pnpm 10
// writes an environment document ahead of the lockfile when the project pins
// its package manager, and decoding only the first document read that
// environment document alone: pnpm's own binaries, and none of the project's
// dependencies. A parse error in any document fails the file, because reading
// half of it is the failure being avoided.
func (e *Extractor) Parse(r io.Reader, filename string) (languages.Bom, error) {
	lock := pnpmLock{Packages: map[string]pnpmPackageEntry{}}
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
			lock.addConfigDependencies(&doc)
			continue
		}
		if lock.LockfileVersion == nil {
			lock.LockfileVersion = doc.LockfileVersion
		}
		maps.Copy(lock.Packages, doc.Packages)
	}

	if filename != "" {
		lock.evidence = append(lock.evidence, filename)
	}

	return &lock, nil
}

// addConfigDependencies records an environment document's
// configDependencies. Its packageManagerDependencies (pnpm itself, and its
// per-platform binaries) are pnpm's tooling, not the project's, and are not
// inventoried.
func (l *pnpmLock) addConfigDependencies(doc *pnpmDocument) {
	for _, imp := range doc.Importers {
		for name, dep := range imp.ConfigDependencies {
			if name == "" || dep.Version == "" {
				continue
			}
			if l.configDeps == nil {
				l.configDeps = map[string]pnpmConfigDep{}
			}
			// The version may carry an integrity suffix ("1.0.0+sha512-...").
			version, _, _ := strings.Cut(dep.Version, "+")
			cd := pnpmConfigDep{version: version}
			if entry, ok := doc.Packages[name+"@"+version]; ok {
				cd.integrity = entry.Resolution.Integrity
			}
			l.configDeps[name] = cd
		}
	}
}

// Root returns nil — pnpm-lock.yaml does not contain a root project entry.
func (l *pnpmLock) Root() *languages.Package {
	return nil
}

// Direct returns nil — pnpm-lock.yaml does not distinguish direct from transitive
// without cross-referencing package.json.
func (l *pnpmLock) Direct() languages.Packages {
	return nil
}

// Transitive returns all packages listed in the lockfile.
func (l *pnpmLock) Transitive() languages.Packages {
	var packages languages.Packages
	ver := l.lockfileVersionFloat()

	for key, entry := range l.Packages {
		name, version, ok := parsePnpmPackageKey(key, ver)

		// A git or tarball dependency's key holds a location where the
		// version would be; the entry states the version.
		var qualifiers packageurl.Qualifiers
		if ok && isURLResolution(version) {
			qualifiers = sourceQualifiers(entry.Resolution, version)
			version = ""
		}

		// Explicit Name/Version fields take precedence (used in v9, and
		// in v5 for tarball/git packages with unparseable keys).
		if entry.Name != "" {
			name = entry.Name
			ok = true
		}
		if entry.Version != "" {
			version = entry.Version
			ok = true
		}

		if !ok || name == "" || version == "" {
			log.Debug().Str("key", languages.ScrubURL(key)).Msg("cannot parse pnpm package key")
			continue
		}

		packages = append(packages, &languages.Package{
			Name:         name,
			Version:      version,
			Purl:         javascript.NewPackageUrlWithQualifiers(name, version, qualifiers),
			Cpes:         javascript.NewCpes(name, version),
			EvidenceList: javascript.NewEvidenceList(l.evidence),
			DependsOn:    dependsOnRefs(entry.Dependencies),
			Scope:        scopeOf(entry, ver),
			Hashes:       javascript.NewHashes(entry.Resolution.Integrity),
		})
	}

	// Configuration dependencies are installed and run at install time, and
	// never ship: dev scope.
	for name, cd := range l.configDeps {
		packages = append(packages, &languages.Package{
			Name:         name,
			Version:      cd.version,
			Purl:         javascript.NewPackageUrl(name, cd.version),
			Cpes:         javascript.NewCpes(name, cd.version),
			EvidenceList: javascript.NewEvidenceList(l.evidence),
			Scope:        languages.PackageScopeDev,
			Hashes:       javascript.NewHashes(cd.integrity),
		})
	}

	return packages
}
