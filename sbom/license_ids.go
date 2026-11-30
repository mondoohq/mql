// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	_ "embed"
	"strings"
	"sync"
)

// CycloneDX and SPDX each publish the license identifiers that they accept.
// The CycloneDX list is a copy of the SPDX list, made at a different time, so
// the two can differ. Each renderer reads the list of its own format.

// cycloneDXLicenseIDList holds the identifiers that CycloneDX accepts in
// license.id, one on each line. It is the enum of spdx.schema.json in the
// CycloneDX specification, which holds SPDX licenses and SPDX exceptions. To
// update it, run:
//
//	curl -sL https://cyclonedx.org/schema/spdx.schema.json | jq -r '.enum[]' > cyclonedx_license_ids.txt
//
//go:embed cyclonedx_license_ids.txt
var cycloneDXLicenseIDList string

// spdxLicenseIDList holds the identifiers on the SPDX license list, one on each
// line. It does not hold the SPDX exceptions, which are valid only after WITH.
// To update it, run:
//
//	curl -sL https://spdx.org/licenses/licenses.json | jq -r '.licenses[].licenseId' | LC_ALL=C sort > spdx_license_ids.txt
//
//go:embed spdx_license_ids.txt
var spdxLicenseIDList string

// spdxExceptionIDList holds the identifiers on the SPDX exceptions list, one on
// each line. To update it, run:
//
//	curl -sL https://spdx.org/licenses/exceptions.json | jq -r '.exceptions[].licenseExceptionId' | LC_ALL=C sort > spdx_exception_ids.txt
//
//go:embed spdx_exception_ids.txt
var spdxExceptionIDList string

var cycloneDXLicenseIDs = sync.OnceValue(func() map[string]struct{} {
	ids := map[string]struct{}{}
	for id := range strings.Lines(cycloneDXLicenseIDList) {
		ids[strings.TrimSpace(id)] = struct{}{}
	}
	return ids
})

var spdxLicenseIDs = sync.OnceValue(func() map[string]struct{} {
	ids := map[string]struct{}{}
	for id := range strings.Lines(spdxLicenseIDList) {
		ids[strings.ToLower(strings.TrimSpace(id))] = struct{}{}
	}
	return ids
})

var spdxExceptionIDs = sync.OnceValue(func() map[string]struct{} {
	ids := map[string]struct{}{}
	for id := range strings.Lines(spdxExceptionIDList) {
		ids[strings.ToLower(strings.TrimSpace(id))] = struct{}{}
	}
	return ids
})

// isCycloneDXLicenseID reports whether s is an identifier that the CycloneDX
// schema accepts in license.id. The schema compares the value as written, so
// the comparison here is case-sensitive too.
func isCycloneDXLicenseID(s string) bool {
	_, ok := cycloneDXLicenseIDs()[s]
	return ok
}

// isSPDXLicenseID reports whether s is on the SPDX license list. SPDX matches
// identifiers without regard to letter case, so "mit" is on the list.
func isSPDXLicenseID(s string) bool {
	_, ok := spdxLicenseIDs()[strings.ToLower(s)]
	return ok
}

// isSPDXExceptionID reports whether s is on the SPDX exceptions list, without
// regard to letter case.
func isSPDXExceptionID(s string) bool {
	_, ok := spdxExceptionIDs()[strings.ToLower(s)]
	return ok
}
