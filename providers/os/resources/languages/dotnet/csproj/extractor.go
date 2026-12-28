// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package csproj

import (
	"encoding/xml"
	"io"
	"strings"

	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/providers/os/resources/languages/dotnet"
)

var (
	_ languages.Extractor = (*Extractor)(nil)
	_ languages.Bom       = (*project)(nil)
)

// Extractor parses .NET project files (.csproj, .fsproj, .vbproj) for PackageReference elements.
type Extractor struct {
	// CentralVersions, when set, supplies the versions Central Package
	// Management assigns the project (see CentralVersionResolver): the
	// version of a PackageReference that states none.
	//
	// Left nil the parser stays hermetic and behaves exactly as before: a
	// PackageReference without a Version (or VersionOverride) has no version.
	CentralVersions CentralVersionResolver
}

func (e *Extractor) Name() string {
	return "csproj"
}

func (e *Extractor) Parse(r io.Reader, filename string) (languages.Bom, error) {
	var proj project
	if err := xml.NewDecoder(r).Decode(&proj); err != nil {
		return nil, err
	}

	if filename != "" {
		proj.evidence = append(proj.evidence, filename)
	}
	if e.CentralVersions != nil {
		if central := e.CentralVersions.CentralPackageVersions(filename); len(central) > 0 {
			proj.central = make(map[string]string, len(central))
			for id, v := range central {
				proj.central[strings.ToLower(id)] = v
			}
		}
	}

	return &proj, nil
}

// allPackageRefs returns all PackageReference elements across all ItemGroups.
func (p *project) allPackageRefs() []packageReference {
	var refs []packageReference
	for _, ig := range p.ItemGroups {
		refs = append(refs, ig.PackageReferences...)
	}
	return refs
}

// Root returns nil — project files do not expose the project itself as a package.
func (p *project) Root() *languages.Package {
	return nil
}

// Direct returns non-development PackageReferences.
func (p *project) Direct() languages.Packages {
	var direct languages.Packages
	for _, ref := range p.allPackageRefs() {
		if ref.isDev() {
			continue
		}
		direct = append(direct, makePackage(ref, p.versionOf(ref), p.evidence))
	}
	return direct
}

// Transitive returns all PackageReferences (csproj only declares direct deps).
func (p *project) Transitive() languages.Packages {
	var all languages.Packages
	for _, ref := range p.allPackageRefs() {
		all = append(all, makePackage(ref, p.versionOf(ref), p.evidence))
	}
	return all
}

// versionOf is the version a PackageReference resolves to.
//
// Under Central Package Management (the resolver supplied central versions),
// MSBuild's order applies: the reference's VersionOverride, then the central
// version. A Version on the reference is an error there (NU1008) and is only
// a last resort. Without central versions the reference's own Version is the
// answer; VersionOverride exists only under Central Package Management, so it
// is still the project's own statement and serves as the fallback.
func (p *project) versionOf(ref packageReference) string {
	if len(p.central) > 0 {
		if v := ref.versionOverride(); v != "" {
			return v
		}
		if v := p.central[strings.ToLower(ref.Include)]; v != "" {
			return v
		}
		return ref.version()
	}
	if v := ref.version(); v != "" {
		return v
	}
	return ref.versionOverride()
}

// makePackage reports one PackageReference. A project file only lists what the
// project references itself, so every entry is a direct dependency. A reference
// with PrivateAssets="all" is consumed at build time and not passed on (an
// analyzer, a test adapter, a build tool), which is development scope.
func makePackage(ref packageReference, version string, evidence []string) *languages.Package {
	scope := languages.PackageScopeProd
	if ref.isDev() {
		scope = languages.PackageScopeDev
	}
	return &languages.Package{
		Scope:        scope,
		Direct:       languages.DirectFlag(true),
		Name:         ref.Include,
		Version:      version,
		Purl:         dotnet.NewPackageUrl(ref.Include, version),
		Cpes:         dotnet.NewCpes(ref.Include, version),
		EvidenceList: dotnet.NewEvidenceList(evidence),
	}
}
