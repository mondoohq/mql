// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"slices"
	"strings"

	cyclonedx "github.com/CycloneDX/cyclonedx-go"
)

// subjectKind is what an SBOM describes, which decides the type of the
// document's root element in both formats.
type subjectKind int

const (
	// subjectApplication is a source tree, a directory, or anything that does
	// not say what it is. It is the type every consumer tested accepts.
	subjectApplication subjectKind = iota
	// subjectContainer is a container image or a running container.
	subjectContainer
	// subjectOperatingSystem is a host: an installed operating system.
	subjectOperatingSystem
)

// Platform ids that name a container, as providers/os/id/containerid writes
// them, and that the CycloneDX parser writes back for a `container` root.
var containerPlatformIDPrefixes = []string{
	"//platformid.api.mondoo.app/runtime/docker/images/",
	"//platformid.api.mondoo.app/runtime/docker/containers/",
}

// hostnamePlatformIDPrefix is the id the CycloneDX parser gives an
// `operating-system` root.
const hostnamePlatformIDPrefix = "//platformid.api.mondoo.app/hostname/"

// Platform families of an installed operating system.
var operatingSystemFamilies = []string{"linux", "unix", "windows", "darwin", "bsd"}

// subjectOf reads what the BOM describes from its asset. A container is
// checked first, because an image's platform is the operating system inside
// it and carries that system's family.
func subjectOf(bom *Sbom) subjectKind {
	asset := bom.GetAsset()
	for _, id := range asset.GetPlatformIds() {
		for _, prefix := range containerPlatformIDPrefixes {
			if strings.HasPrefix(id, prefix) {
				return subjectContainer
			}
		}
	}
	for _, id := range asset.GetPlatformIds() {
		if strings.HasPrefix(id, hostnamePlatformIDPrefix) {
			return subjectOperatingSystem
		}
	}
	for _, family := range asset.GetPlatform().GetFamily() {
		if slices.Contains(operatingSystemFamilies, strings.ToLower(family)) {
			return subjectOperatingSystem
		}
	}
	return subjectApplication
}

// cycloneDXType is the CycloneDX component type of the subject. It is never
// `device`, which CycloneDX defines as a piece of hardware.
func (k subjectKind) cycloneDXType() cyclonedx.ComponentType {
	switch k {
	case subjectContainer:
		return cyclonedx.ComponentTypeContainer
	case subjectOperatingSystem:
		return cyclonedx.ComponentTypeOS
	default:
		return cyclonedx.ComponentTypeApplication
	}
}

// spdxPurpose is the SPDX 2.3 primary package purpose of the subject.
func (k subjectKind) spdxPurpose() string {
	switch k {
	case subjectContainer:
		return "CONTAINER"
	case subjectOperatingSystem:
		return "OPERATING_SYSTEM"
	default:
		return "APPLICATION"
	}
}
