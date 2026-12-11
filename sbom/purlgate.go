// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"errors"

	"github.com/package-url/packageurl-go"
	"github.com/rs/zerolog/log"
)

// emittablePurl returns the purl to write for a package, or "" when the
// package's purl is one a conformant consumer cannot parse.
//
// A consumer that validates purls may refuse the whole document over one
// malformed purl, such as an npm purl with an empty name. Dropping the identifier costs one package its
// vulnerability matching instead of costing every package. The package itself
// stays in the document, with its name and version.
//
// This is a backstop. Every malformed purl seen so far had its root cause in an
// extractor, and is fixed there.
func emittablePurl(pkg *Package) string {
	if pkg.GetPurl() == "" {
		return ""
	}
	if err := validatePurl(pkg.GetPurl()); err != nil {
		log.Warn().Str("purl", pkg.GetPurl()).Str("package", pkg.GetName()).
			Strs("evidence", evidenceValues(pkg)).Err(err).
			Msg("sbom> not emitting a purl a consumer cannot parse")
		return ""
	}
	return pkg.GetPurl()
}

// validatePurl reports why a purl is not one a conformant consumer accepts.
// packageurl-go applies the specification's per-type rules (a swift purl needs
// a namespace, a julia purl a uuid). It leaves out maven's groupId, which has
// been measured missing in practice, and github's owner. golang is not checked:
// the standard library's purl, pkg:golang/stdlib, has no namespace and is
// written that way by every producer.
func validatePurl(s string) error {
	p, err := packageurl.FromString(s)
	if err != nil {
		return err
	}
	if p.Name == "" {
		return errors.New("purl has no name")
	}
	if p.Namespace == "" {
		switch p.Type {
		case packageurl.TypeMaven:
			return errors.New("a maven purl requires a namespace (groupId)")
		case packageurl.TypeGithub:
			return errors.New("a github purl requires a namespace (owner)")
		}
	}
	return nil
}

// emittedVersion is the version written next to a purl. The two must agree:
// a consumer keys on the purl, a converter on the
// version field, and a document where they differ turns into two different
// packages depending on which one reads it. When they disagree the purl wins,
// because it is the identifier vulnerability matching uses.
func emittedVersion(pkg *Package, purl string) string {
	if purl == "" {
		return pkg.GetVersion()
	}
	p, err := packageurl.FromString(purl)
	if err != nil || p.Version == "" || p.Version == pkg.GetVersion() {
		return pkg.GetVersion()
	}
	log.Debug().Str("purl", purl).Str("version", pkg.GetVersion()).
		Msg("sbom> package version disagrees with its purl, writing the purl's")
	return p.Version
}

func evidenceValues(pkg *Package) []string {
	out := make([]string, 0, len(pkg.GetEvidenceList()))
	for _, e := range pkg.GetEvidenceList() {
		out = append(out, e.GetValue())
	}
	return out
}
