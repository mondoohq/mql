// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package fex

import "regexp"

//go:generate protoc --plugin=protoc-gen-go=../../../../scripts/protoc/protoc-gen-go --plugin=protoc-gen-go-vtproto=../../../../scripts/protoc/protoc-gen-go-vtproto --go_out=. --go_opt=paths=source_relative --go-vtproto_out=. --go-vtproto_opt=paths=source_relative --go-vtproto_opt=features=marshal+unmarshal+size fex.proto

// FexToDocument wraps a FindingExchange in a FindingDocument.
func FexToDocument(f *FindingExchange) *FindingDocument {
	return &FindingDocument{
		Finding: &FindingDocument_Fex{Fex: f},
	}
}

// FexToDocuments wraps each FindingExchange in a FindingDocument.
func FexToDocuments(fexes []*FindingExchange) []*FindingDocument {
	docs := make([]*FindingDocument, 0, len(fexes))
	for _, f := range fexes {
		docs = append(docs, FexToDocument(f))
	}
	return docs
}

// VexToDocument wraps a VulnerabilityExchange in a FindingDocument.
func VexToDocument(v *VulnerabilityExchange) *FindingDocument {
	return &FindingDocument{
		Finding: &FindingDocument_Vex{Vex: v},
	}
}

// VexToDocuments wraps each VulnerabilityExchange in a FindingDocument.
func VexToDocuments(vexes []*VulnerabilityExchange) []*FindingDocument {
	docs := make([]*FindingDocument, 0, len(vexes))
	for _, v := range vexes {
		docs = append(docs, VexToDocument(v))
	}
	return docs
}

// NewRemediation builds a Remediation with the Fix category and the given
// summary, details, and optional URL.
func NewRemediation(summary, details, url string) *Remediation {
	return &Remediation{
		Category: Remediation_Fix,
		Summary:  summary,
		Details:  details,
		Url:      url,
	}
}

// MaxReporterLength is the longest FindingsUploadRequest.reporter value, in
// bytes.
const MaxReporterLength = 64

var reporterPattern = regexp.MustCompile(`^[a-z0-9-]+:[a-z0-9-]+$`)

// ValidReporter reports whether s has the format of a
// FindingsUploadRequest.reporter value: "<producer>:<mode>", lower-case ASCII
// letters, digits and "-", one ":" separating two non-empty parts, at most
// MaxReporterLength bytes. It checks the format only; which values a source
// may send is decided by the platform. The empty string is not a reporter
// value: a request without a reporter leaves the field unset.
func ValidReporter(s string) bool {
	return len(s) <= MaxReporterLength && reporterPattern.MatchString(s)
}

// FindingIdentities returns every identifier a finding is known by: its id
// first, then each alias in order, without empty values or repeats. A consumer
// that stores findings matches an incoming finding to a stored one when the two
// identity lists share a value, on the same asset and from the same source. The
// incoming `id` then becomes the stored finding's canonical id, and the stored
// identifiers are kept as aliases, so the finding's history continues across a
// rename.
func FindingIdentities(f *FindingExchange) []string {
	if f == nil {
		return nil
	}
	out := make([]string, 0, 1+len(f.GetAliases()))
	seen := make(map[string]struct{}, 1+len(f.GetAliases()))
	add := func(s string) {
		if s == "" {
			return
		}
		if _, dup := seen[s]; dup {
			return
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	add(f.GetId())
	for _, a := range f.GetAliases() {
		add(a)
	}
	return out
}
