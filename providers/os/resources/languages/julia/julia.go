// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package julia

import (
	"github.com/package-url/packageurl-go"
	"go.mondoo.com/mql/sbom"
)

// NewPackageUrl creates a Julia package URL.
// Format: pkg:julia/name@version?uuid=<package uuid>
//
// The purl type requires the uuid qualifier: a Julia package is identified by
// its UUID, and two registries may hold different packages under one name. A
// purl without it is not a valid julia purl, and parsers reject it. With no
// uuid to give, the result is empty, so that the package is listed by name and
// version without a coordinate nobody can read.
func NewPackageUrl(name string, version string, uuid string) string {
	if uuid == "" {
		return ""
	}
	return packageurl.NewPackageURL(
		"julia",
		"",
		name,
		version,
		packageurl.QualifiersFromMap(map[string]string{"uuid": uuid}),
		"").String()
}

// NewEvidence creates a file evidence entry.
func NewEvidence(path string) *sbom.Evidence {
	return &sbom.Evidence{
		Type:  sbom.EvidenceType_EVIDENCE_TYPE_FILE,
		Value: path,
	}
}
