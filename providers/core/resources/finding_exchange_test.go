// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources_test

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"go.mondoo.com/mql/providers-sdk/v1/testutils"
)

// expectedFindingID computes the documented id rule on its own, without the
// implementation: the first 16 hex characters of SHA-256 over ref, file
// path, and file digest, joined by NUL.
func expectedFindingID(ref, filePath, fileSha256 string) string {
	sum := sha256.Sum256([]byte(ref + "\x00" + filePath + "\x00" + fileSha256))
	return hex.EncodeToString(sum[:])[:16]
}

// fullFinding sets every field, with source, category, severity, and file
// digest in mixed case.
const fullFinding = `finding.exchange(source: "YARA", ref: "EICAR_Test_File", id: "f-1",` +
	` category: "Malware", severity: "HIGH", summary: "EICAR test file",` +
	` description: "Matches the EICAR test string",` +
	` references: ["https://www.eicar.org/download-anti-malware-testfile/", ""],` +
	` filePath: "/tmp/eicar.com",` +
	` fileSha256: "275A021BBFB6489E54D471899F7DB9D1663FC695EC2FE2A2C4538AABF651FD0F",` +
	` properties: {"namespace": "test"})`

// minimalFinding sets only the two required fields.
const minimalFinding = `finding.exchange(source: "yara", ref: "minimal_rule")`

func TestFindingExchange_GivenFields(t *testing.T) {
	// Synthetic: every field given by name reads back by value; source,
	// category, severity, and file digest are lowercased, ref and the other
	// strings are kept as given, and empty references are dropped.
	x.TestSimple(t, []testutils.SimpleTest{
		{Code: fullFinding + `.id`, Expectation: "f-1"},
		{Code: fullFinding + `.source`, Expectation: "yara"},
		{Code: fullFinding + `.ref`, Expectation: "EICAR_Test_File"},
		{Code: fullFinding + `.category`, Expectation: "malware"},
		{Code: fullFinding + `.severity`, Expectation: "high"},
		{Code: fullFinding + `.summary`, Expectation: "EICAR test file"},
		{Code: fullFinding + `.description`, Expectation: "Matches the EICAR test string"},
		{Code: fullFinding + `.references`, Expectation: []any{"https://www.eicar.org/download-anti-malware-testfile/"}},
		{Code: fullFinding + `.filePath`, Expectation: "/tmp/eicar.com"},
		{Code: fullFinding + `.fileSha256`, Expectation: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"},
		{Code: fullFinding + `.properties`, Expectation: map[string]any{"namespace": "test"}},
	})
}

func TestFindingExchange_Defaults(t *testing.T) {
	// Synthetic: fields that are not given read as empty values, not null and
	// not an error.
	x.TestSimple(t, []testutils.SimpleTest{
		{Code: minimalFinding + `.category`, Expectation: ""},
		{Code: minimalFinding + `.severity`, Expectation: ""},
		{Code: minimalFinding + `.summary`, Expectation: ""},
		{Code: minimalFinding + `.description`, Expectation: ""},
		{Code: minimalFinding + `.references`, Expectation: []any{}},
		{Code: minimalFinding + `.filePath`, Expectation: ""},
		{Code: minimalFinding + `.fileSha256`, Expectation: ""},
		{Code: minimalFinding + `.properties`, Expectation: map[string]any{}},
		// Synthetic: with no id, no file path and no digest, the id derives
		// from ref alone.
		{Code: minimalFinding + `.id`, Expectation: expectedFindingID("minimal_rule", "", "")},
	})
}

func TestFindingExchange_DerivedID(t *testing.T) {
	x.TestSimple(t, []testutils.SimpleTest{
		// Synthetic: a finding without id gets the documented digest of ref,
		// file path, and file digest; the digest is lowercased before hashing.
		{
			Code:        `finding.exchange(source: "yara", ref: "r", filePath: "/a", fileSha256: "ABC").id`,
			Expectation: expectedFindingID("r", "/a", "abc"),
		},
		// Synthetic: the same rule on a different file gets a different id.
		{
			Code: `finding.exchange(source: "yara", ref: "r", filePath: "/a").id !=` +
				` finding.exchange(source: "yara", ref: "r", filePath: "/b").id`,
			ResultIndex: 2,
			Expectation: true,
		},
		// Synthetic: the separator keeps ref "ab" + path "c" apart from ref
		// "a" + path "bc".
		{
			Code: `finding.exchange(source: "yara", ref: "ab", filePath: "c").id !=` +
				` finding.exchange(source: "yara", ref: "a", filePath: "bc").id`,
			ResultIndex: 2,
			Expectation: true,
		},
	})
}

func TestFindingExchange_NoCacheCollision(t *testing.T) {
	x.TestSimple(t, []testutils.SimpleTest{
		// Synthetic: the same explicit id from two sources stays two findings.
		{
			Code: `[finding.exchange(source: "a", ref: "r", id: "1", summary: "from a").summary,` +
				` finding.exchange(source: "b", ref: "r", id: "1", summary: "from b").summary]`,
			Expectation: []any{"from a", "from b"},
		},
		// Synthetic: the same explicit id for two rules of one source stays
		// two findings.
		{
			Code: `[finding.exchange(source: "c", ref: "r1", id: "1", summary: "rule 1").summary,` +
				` finding.exchange(source: "c", ref: "r2", id: "1", summary: "rule 2").summary]`,
			Expectation: []any{"rule 1", "rule 2"},
		},
	})
}

func TestFindingExchange_SeverityAliases(t *testing.T) {
	x.TestSimple(t, []testutils.SimpleTest{
		// Synthetic: "info" is the lowest level in many rule formats and reads
		// as the FEX name for it.
		{
			Code:        `finding.exchange(source: "yara", ref: "s1", severity: "Info").severity`,
			Expectation: "none",
		},
		// Synthetic: the long form reads the same.
		{
			Code:        `finding.exchange(source: "yara", ref: "s2", severity: "informational").severity`,
			Expectation: "none",
		},
	})
}

func TestFindingExchange_Validation(t *testing.T) {
	x.TestSimple(t, []testutils.SimpleTest{
		// Synthetic: a severity outside the FEX severity ratings.
		{
			Code:  `finding.exchange(source: "yara", ref: "v1", severity: "urgent").severity`,
			Error: `finding.exchange severity "urgent" is not supported, use one of: critical, high, medium, low, none`,
		},
		// Synthetic: a category outside the FEX finding categories.
		{
			Code:  `finding.exchange(source: "yara", ref: "v2", category: "misconfiguration").category`,
			Error: `finding.exchange category "misconfiguration" is not supported, use one of: security, vulnerability, advisory, threat, malware, informational, secret`,
		},
		// Synthetic: empty source.
		{
			Code:  `finding.exchange(source: "", ref: "v3").ref`,
			Error: `finding.exchange requires a non-empty 'source'`,
		},
		// Synthetic: ref missing.
		{
			Code:  `finding.exchange(source: "yara").source`,
			Error: `finding.exchange requires a non-empty 'ref'`,
		},
		// Synthetic: ref of whitespace only.
		{
			Code:  `finding.exchange(source: "yara", ref: "   ").source`,
			Error: `finding.exchange requires a non-empty 'ref'`,
		},
	})
}
