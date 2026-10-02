// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package packagelockjson

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"

	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/providers/os/resources/languages/javascript"
)

var (
	_ languages.Extractor = (*Extractor)(nil)
	_ languages.Bom       = (*packageLock)(nil)
)

// Extractor is the parser for the package.lock file npm format.
// see https://docs.npmjs.com/cli/v10/configuring-npm/package-lock-json
type Extractor struct {
}

func (p *Extractor) Name() string {
	return "packagelockjson"
}

func (p *Extractor) Parse(r io.Reader, filename string) (languages.Bom, error) {
	var packageJsonLock packageLock
	err := json.NewDecoder(skipByteOrderMark(r)).Decode(&packageJsonLock)
	if err != nil {
		return nil, err
	}

	if filename != "" {
		packageJsonLock.evidence = append(packageJsonLock.evidence, filename)
	}

	return &packageJsonLock, nil
}

// ParseInstalled reads the hidden lockfile npm keeps in
// node_modules/.package-lock.json, whose keys are install paths relative to
// projectDir. Each package's evidence is the package.json in its own install
// directory, so two installs of one name at different versions stay apart.
func ParseInstalled(r io.Reader, projectDir string) (languages.Packages, error) {
	var lock packageLock
	if err := json.NewDecoder(r).Decode(&lock); err != nil {
		return nil, err
	}
	lock.installDir = projectDir
	return lock.Transitive(), nil
}

func (p *packageLock) Root() *languages.Package {
	root := &languages.Package{
		Name:         p.Name,
		Version:      p.Version,
		Purl:         javascript.NewPackageUrl(p.Name, p.Version),
		Cpes:         javascript.NewCpes(p.Name, p.Version),
		EvidenceList: javascript.NewEvidenceList(p.evidence),
	}
	return root
}

func (p *packageLock) Direct() languages.Packages {
	// search for root package, read the packages field

	// at this point we only support lockfileVersion: 2 with direct dependencies
	if p.Packages == nil {
		return nil
	}

	rootPkg, ok := p.Packages[""]
	if !ok {
		return nil
	}

	idx := p.purlIndex()
	filteredList := []*languages.Package{}
	for name := range rootPkg.Dependencies {
		// The root's declared dependencies are keyed in `packages` by their
		// install path, node_modules/<name> (npm hoists direct deps to the root
		// node_modules), not by bare name. Look them up there; keying by bare
		// name matched nothing for lockfileVersion 2+, so Direct() returned an
		// empty set. Build Name/Purl/Cpes from the path key exactly as
		// Transitive() does, so a package's Direct and Transitive representations
		// (and their refs) are identical.
		path := "node_modules/" + name
		pkg, ok := p.Packages[path]
		if !ok {
			continue
		}

		// An alias installs another package under this name; report the
		// package installed.
		name = packageLockEntryName(path, pkg)
		filteredList = append(filteredList, &languages.Package{
			Name:    name,
			Version: pkg.Version,
			// npm's lockfile writes `license` as either a string or an array;
			// the parser normalizes both to a slice, and an array means a
			// choice among them.
			License:      languages.LicenseExpression(pkg.License),
			Purl:         idx[path],
			Cpes:         javascript.NewCpes(name, pkg.Version),
			EvidenceList: javascript.NewEvidenceList(p.evidence),
			DependsOn:    dependsOnRefs(p.Packages, idx, path, pkg.Dependencies),
			Scope:        scopeOf(pkg),
			Hashes:       javascript.NewHashes(pkg.Integrity),
		})
	}

	return filteredList
}

func (p *packageLock) Transitive() languages.Packages {
	var transitive languages.Packages
	if p.Packages != nil {
		idx := p.purlIndex()
		for k, v := range p.Packages {
			// Keys are install paths; the package name is the last node_modules
			// segment. The root package has key "" and carries its name in v.Name.
			name := packageLockEntryName(k, v)

			evidence := p.evidence
			if p.installDir != "" && k != "" {
				evidence = []string{filepath.Join(p.installDir, filepath.FromSlash(k), "package.json")}
			}

			transitive = append(transitive, &languages.Package{
				Name:    name,
				Version: v.Version,
				// Only lockfileVersion 2+ (the `packages` map) records a
				// per-package license; the legacy v1 `dependencies` tree below
				// carries none, so there is nothing to read there.
				License:      languages.LicenseExpression(v.License),
				Purl:         idx[k],
				Cpes:         javascript.NewCpes(name, v.Version),
				EvidenceList: javascript.NewEvidenceList(evidence),
				DependsOn:    dependsOnRefs(p.Packages, idx, k, v.Dependencies),
				Scope:        scopeOf(v),
				Hashes:       javascript.NewHashes(v.Integrity),
			})
		}
	} else if p.Dependencies != nil {
		for k, v := range p.Dependencies {
			name, version := k, v.Version
			if n, ver, ok := packageLockAlias(v.Version); ok {
				name, version = n, ver
			}
			transitive = append(transitive, &languages.Package{
				Name:         name,
				Version:      version,
				Purl:         javascript.NewPackageUrl(name, version),
				Cpes:         javascript.NewCpes(name, version),
				EvidenceList: javascript.NewEvidenceList(p.evidence),
				Hashes:       javascript.NewHashes(v.Integrity),
			})
		}
	}
	return transitive
}

// skipByteOrderMark returns r without the UTF-8 byte order mark a lockfile
// saved by some Windows editors starts with. npm strips it before parsing;
// encoding/json rejects it.
func skipByteOrderMark(r io.Reader) io.Reader {
	br := bufio.NewReader(r)
	if b, err := br.Peek(3); err == nil && bytes.Equal(b, []byte("\xef\xbb\xbf")) {
		_, _ = br.Discard(3)
	}
	return br
}
