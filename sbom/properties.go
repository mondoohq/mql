// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"strconv"
	"strings"

	"github.com/CycloneDX/cyclonedx-go"
)

// CycloneDX models neither the source package a binary was built from nor an
// operating system's architecture, title or family, so they travel as
// namespaced properties. The same mechanism already carries the parts of a
// license conclusion the schema has no home for.
//
// The source package is the one that has to survive. Debian and RPM advisories
// are published against it, so an advisory for glibc reaches the installed
// libc6 and libc-bin through this field and no other. A BOM written without it
// scans clean: the packages are all present and correct, nothing matches them,
// and the result is indistinguishable from an asset that genuinely has no
// findings.
const (
	propPlatformArch   = "mondoo:platform:arch"
	propPlatformTitle  = "mondoo:platform:title"
	propPlatformFamily = "mondoo:platform:family"
	propPackageOrigin  = "mondoo:package:origin"
	propPackageArch    = "mondoo:package:arch"

	// Where a package came from (ADR 049). os-provided is written only when
	// the scan answered it: an absent property means unknown, not false.
	propPackageOSProvided    = "mondoo:package:os-provided"
	propPackageSourceChannel = "mondoo:package:source:channel"
	propPackageSourceName    = "mondoo:package:source:name"
	propPackageSourceURL     = "mondoo:package:source:url"

	// A declaration that names a range rather than one version. version-range
	// keeps the range as written; version-is-floor says the version field
	// holds its lower bound rather than a resolved version. Absent means the
	// version was resolved.
	propPackageVersionRange   = "mondoo:package:version-range"
	propPackageVersionIsFloor = "mondoo:package:version-is-floor"

	// Whether the project names the package as a dependency itself. Written
	// only when the manifest said so: an absent property means unknown, not
	// transitive.
	propPackageDirect = "mondoo:package:direct"
)

// A binary's code signature has no home in CycloneDX: component.signature
// would claim the BOM entry itself is signed, not the file it describes.
const (
	propSignatureStatus     = "mondoo:signature:status"
	propSignatureSignerOrg  = "mondoo:signature:signer:organization"
	propSignatureSignerName = "mondoo:signature:signer:commonName"
)

// platformProperties renders the platform fields CycloneDX cannot hold, or nil
// when there is nothing to carry.
func platformProperties(platform *Platform) *[]cyclonedx.Property {
	if platform == nil {
		return nil
	}
	props := appendProp(nil, propPlatformArch, platform.GetArch())
	props = appendProp(props, propPlatformTitle, platform.GetTitle())
	props = appendProp(props, propPlatformFamily, strings.Join(platform.GetFamily(), ","))
	if len(props) == 0 {
		return nil
	}
	return &props
}

// packageProperties renders the package fields CycloneDX cannot hold, or nil
// when there is nothing to carry.
func packageProperties(pkg *Package) *[]cyclonedx.Property {
	if pkg == nil {
		return nil
	}
	props := appendProp(nil, propPackageOrigin, pkg.Origin)
	props = appendProp(props, propPackageArch, pkg.Architecture)
	if sig := pkg.GetSignature(); sig != nil {
		props = appendProp(props, propSignatureStatus, sig.GetStatus())
		props = appendProp(props, propSignatureSignerOrg, sig.GetSignerOrganization())
		props = appendProp(props, propSignatureSignerName, sig.GetSignerCommonName())
	}
	if pkg.OsProvided != nil {
		props = appendProp(props, propPackageOSProvided, strconv.FormatBool(pkg.GetOsProvided()))
	}
	if src := pkg.GetSource(); src != nil {
		props = appendProp(props, propPackageSourceChannel, src.GetChannel())
		props = appendProp(props, propPackageSourceName, src.GetName())
		props = appendProp(props, propPackageSourceURL, src.GetUrl())
	}
	props = append(props, versionRangeProperties(pkg)...)
	if pkg.Direct != nil {
		props = appendProp(props, propPackageDirect, strconv.FormatBool(pkg.GetDirect()))
	}
	if len(props) == 0 {
		return nil
	}
	return &props
}

func appendProp(props []cyclonedx.Property, name, value string) []cyclonedx.Property {
	if value == "" {
		return props
	}
	return append(props, cyclonedx.Property{Name: name, Value: value})
}

// applyPlatformProperties restores what platformProperties carried. Values that
// are absent leave what the caller already derived untouched, so a document
// from another tool keeps the family looked up from its name.
func applyPlatformProperties(platform *Platform, props *[]cyclonedx.Property) {
	if platform == nil || props == nil {
		return
	}
	for _, prop := range *props {
		switch prop.Name {
		case propPlatformArch:
			platform.Arch = prop.Value
		case propPlatformTitle:
			platform.Title = prop.Value
		case propPlatformFamily:
			if prop.Value != "" {
				platform.Family = strings.Split(prop.Value, ",")
			}
		}
	}
}

// applyPackageProperties restores what packageProperties carried.
func applyPackageProperties(pkg *Package, props *[]cyclonedx.Property) {
	if pkg == nil || props == nil {
		return
	}
	for _, prop := range *props {
		switch prop.Name {
		case propPackageOrigin:
			pkg.Origin = prop.Value
		case propPackageArch:
			pkg.Architecture = prop.Value
		case propSignatureStatus:
			signatureOf(pkg).Status = prop.Value
		case propSignatureSignerOrg:
			signatureOf(pkg).SignerOrganization = prop.Value
		case propSignatureSignerName:
			signatureOf(pkg).SignerCommonName = prop.Value
		case propPackageOSProvided:
			if v, err := strconv.ParseBool(prop.Value); err == nil {
				pkg.OsProvided = &v
			}
		case propPackageSourceChannel:
			packageSource(pkg).Channel = prop.Value
		case propPackageSourceName:
			packageSource(pkg).Name = prop.Value
		case propPackageSourceURL:
			packageSource(pkg).Url = prop.Value
		case propPackageVersionRange:
			pkg.VersionRange = prop.Value
		case propPackageVersionIsFloor:
			if v, err := strconv.ParseBool(prop.Value); err == nil {
				pkg.VersionIsFloor = &v
			}
		case propPackageDirect:
			if v, err := strconv.ParseBool(prop.Value); err == nil {
				pkg.Direct = &v
			}
		}
	}
}

func signatureOf(pkg *Package) *CodeSignature {
	if pkg.Signature == nil {
		pkg.Signature = &CodeSignature{}
	}
	return pkg.Signature
}

// packageSource returns the package's source, creating it on first use.
func packageSource(pkg *Package) *PackageSource {
	if pkg.Source == nil {
		pkg.Source = &PackageSource{}
	}
	return pkg.Source
}

// versionRangeProperties renders a declared version range and whether the
// version is its floor. A nil floor flag writes nothing: absent means the
// version was resolved. Without a range nothing is written, since a floor flag
// only means something next to the range it is the floor of.
func versionRangeProperties(pkg *Package) []cyclonedx.Property {
	if pkg.GetVersionRange() == "" {
		return nil
	}
	props := appendProp(nil, propPackageVersionRange, pkg.GetVersionRange())
	if pkg.VersionIsFloor != nil {
		props = append(props, cyclonedx.Property{
			Name: propPackageVersionIsFloor, Value: strconv.FormatBool(pkg.GetVersionIsFloor()),
		})
	}
	return props
}

// versionRangeCommentLines states versionRangeProperties one per line, the
// way an SPDX package comment carries what SPDX has no field for.
func versionRangeCommentLines(pkg *Package) []string {
	var lines []string
	for _, p := range versionRangeProperties(pkg) {
		lines = append(lines, p.Name+": "+p.Value)
	}
	return lines
}

// readVersionRangeComment restores the statements versionRangeCommentLines
// writes. Other lines are left alone, and a floor flag that is not a boolean
// is ignored.
func readVersionRangeComment(pkg *Package, comment string) {
	for line := range strings.SplitSeq(comment, "\n") {
		name, value, ok := strings.Cut(line, ": ")
		if !ok {
			continue
		}
		switch strings.TrimSpace(name) {
		case propPackageVersionRange:
			pkg.VersionRange = strings.TrimSpace(value)
		case propPackageVersionIsFloor:
			if v, err := strconv.ParseBool(strings.TrimSpace(value)); err == nil {
				pkg.VersionIsFloor = &v
			}
		}
	}
}
