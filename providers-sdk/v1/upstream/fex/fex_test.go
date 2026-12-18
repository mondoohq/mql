// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package fex

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestFexToDocument(t *testing.T) {
	f := &FindingExchange{Id: "finding-1"}

	doc := FexToDocument(f)

	require.NotNil(t, doc)
	require.Same(t, f, doc.GetFex())
	assert.Nil(t, doc.GetVex())
}

func TestFexToDocuments(t *testing.T) {
	fexes := []*FindingExchange{{Id: "a"}, {Id: "b"}}

	docs := FexToDocuments(fexes)

	require.Len(t, docs, 2)
	assert.Equal(t, "a", docs[0].GetFex().GetId())
	assert.Equal(t, "b", docs[1].GetFex().GetId())

	assert.Empty(t, FexToDocuments(nil))
}

func TestVexToDocument(t *testing.T) {
	v := &VulnerabilityExchange{Id: "CVE-2026-0001"}

	doc := VexToDocument(v)

	require.NotNil(t, doc)
	require.Same(t, v, doc.GetVex())
	assert.Nil(t, doc.GetFex())
}

func TestVexToDocuments(t *testing.T) {
	vexes := []*VulnerabilityExchange{{Id: "CVE-1"}, {Id: "CVE-2"}}

	docs := VexToDocuments(vexes)

	require.Len(t, docs, 2)
	assert.Equal(t, "CVE-1", docs[0].GetVex().GetId())
	assert.Equal(t, "CVE-2", docs[1].GetVex().GetId())

	assert.Empty(t, VexToDocuments(nil))
}

func TestNewRemediation(t *testing.T) {
	r := NewRemediation("upgrade", "bump to 1.2.3", "https://example.com/advisory")

	require.NotNil(t, r)
	assert.Equal(t, Remediation_Fix, r.GetCategory())
	assert.Equal(t, "upgrade", r.GetSummary())
	assert.Equal(t, "bump to 1.2.3", r.GetDetails())
	assert.Equal(t, "https://example.com/advisory", r.GetUrl())
}

func TestHttpRequestEvidenceRoundTrip(t *testing.T) {
	f := &FindingExchange{
		Id: "xss-1",
		Evidences: []*Evidence{{
			Details: &Evidence_HttpRequest{HttpRequest: &HttpRequest{
				Method:   "GET",
				Url:      "https://example.com/search?q=x",
				Param:    "q",
				Attack:   "<script>alert(1)</script>",
				Evidence: "<script>alert(1)</script>",
			}},
		}},
	}
	data, err := f.MarshalVT()
	require.NoError(t, err)

	out := &FindingExchange{}
	require.NoError(t, out.UnmarshalVT(data))

	hr := out.GetEvidences()[0].GetHttpRequest()
	require.NotNil(t, hr)
	assert.Equal(t, "GET", hr.GetMethod())
	assert.Equal(t, "q", hr.GetParam())
	assert.Equal(t, "https://example.com/search?q=x", hr.GetUrl())
}

func TestSourceVersionEvidenceRoundTrip(t *testing.T) {
	when := time.Date(2026, 1, 2, 10, 0, 0, 0, time.UTC)
	f := &FindingExchange{
		Id: "secret-1",
		Evidences: []*Evidence{{
			Details: &Evidence_File{File: &File{
				Path:     "config.env",
				Contents: "sk_live_...",
			}},
			SourceVersion: &SourceVersion{
				Commit: "096bccac898275dadd52c326756d98249599f534",
				Author: "Alice Introducer",
				Email:  "alice@example.com",
				Date:   timestamppb.New(when),
				Url:    "https://github.com/acme/repo/commit/096bccac",
			},
		}},
	}
	data, err := f.MarshalVT()
	require.NoError(t, err)

	out := &FindingExchange{}
	require.NoError(t, out.UnmarshalVT(data))

	sv := out.GetEvidences()[0].GetSourceVersion()
	require.NotNil(t, sv)
	assert.Equal(t, "096bccac898275dadd52c326756d98249599f534", sv.GetCommit())
	assert.Equal(t, "Alice Introducer", sv.GetAuthor())
	assert.Equal(t, "alice@example.com", sv.GetEmail())
	assert.True(t, when.Equal(sv.GetDate().AsTime()))
	assert.Equal(t, "https://github.com/acme/repo/commit/096bccac", sv.GetUrl())
}

func TestValidReporter(t *testing.T) {
	// Synthetic: the reporter format; no producer sends these yet.
	valid := []string{
		"tool:code",
		"tool:dspm",
		"a-b:c1",
		"0:0",
		"a:" + strings.Repeat("b", MaxReporterLength-2), // exactly 64 bytes
	}
	for _, s := range valid {
		assert.True(t, ValidReporter(s), "%q should be a valid reporter", s)
	}

	invalid := []string{
		"",            // empty is valid on the wire, but not a reporter value
		"tool",        // no mode
		"tool:",       // empty mode
		":code",       // empty producer
		"Tool:code",   // upper case
		"tool:code:x", // two separators
		"tool:co de",  // space
		"tool_x:code", // underscore
		"tool:code\n", // trailing newline must not slip past the anchors
		"tööl:code",   // non-ASCII
		"a:" + strings.Repeat("b", MaxReporterLength-1), // 65 bytes
	}
	for _, s := range invalid {
		assert.False(t, ValidReporter(s), "%q should not be a valid reporter", s)
	}
}

func TestReporterRoundTrip(t *testing.T) {
	// Synthetic: wire and proto-JSON encoding of field 14.
	req := &FindingsUploadRequest{Source: "src", Reporter: "tool:dspm"}

	b, err := req.MarshalVT()
	require.NoError(t, err)
	// Field 14, wire type 2: tag byte 0x72, then the length and the bytes.
	assert.Contains(t, string(b), "\x72\x09tool:dspm")

	var got FindingsUploadRequest
	require.NoError(t, got.UnmarshalVT(b))
	assert.Equal(t, "tool:dspm", got.GetReporter())

	j, err := protojson.Marshal(req)
	require.NoError(t, err)
	assert.Contains(t, string(j), `"reporter":"tool:dspm"`)

	var fromJSON FindingsUploadRequest
	require.NoError(t, protojson.Unmarshal([]byte(`{"source":"src","reporter":"tool:code"}`), &fromJSON))
	assert.Equal(t, "tool:code", fromJSON.GetReporter())

	// A request without a reporter carries no field 14, so it encodes exactly
	// as a request built before the field existed.
	without, err := (&FindingsUploadRequest{Source: "src"}).MarshalVT()
	require.NoError(t, err)
	assert.Equal(t, []byte("\x12\x03src"), without)
	jw, err := protojson.Marshal(&FindingsUploadRequest{Source: "src"})
	require.NoError(t, err)
	assert.NotContains(t, string(jw), "reporter")
}

// uploadSetRequest is one part of an upload set with every field that
// carries the set, its counts, the ref and the run metadata.
// Synthetic: field coverage for the upload-set fields; no producer sends
// these yet.
func uploadSetRequest() *FindingsUploadRequest {
	return &FindingsUploadRequest{
		Source:          "xgrep",
		SpaceMrn:        "//captain.api.mondoo.app/spaces/test-space",
		ImportStartedAt: timestamppb.New(time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)),
		CompleteKinds:   []FindingKind{FindingKind_FINDING_KIND_FINDING},
		Findings: FexToDocuments([]*FindingExchange{
			{Id: "rule-1", Summary: "SQL injection"},
		}),
		UploadSetId:           "0b5f2a52-6f0e-4a5e-9a39-7d7a1c6f3e10",
		PartIndex:             1,
		PartCount:             3,
		EligibleFindingsCount: 4123,
		CappedReason:          "platform-no-upload-sets",
		ScanRef: &ScanRef{
			Kind:    ScanRefKind_SCAN_REF_KIND_PULL_REQUEST,
			Number:  4914,
			HeadSha: "096bccac898275dadd52c326756d98249599f534",
			BaseSha: "b241d5eea0000000000000000000000000000000",
		},
		CodeOwnerRules: []*CodeOwnerRule{
			{Pattern: "*.go", Owners: []string{"@acme/go-team", "dev@example.com"}, Line: 3},
			{Pattern: "/docs/", Section: "Docs", Optional: true, Line: 9},
			{Pattern: "/docs/internal/", Section: "Docs", Line: 10, Exclusion: true},
		},
		CodeOwnerRulesTruncated: true,
		CodeOwnersDialect:       "gitlab",
		RunRules: &RunRules{
			Source:         "built-in",
			Count:          2100,
			FallbackReason: "platform-unreachable",
			Skipped:        []string{"org-rule-7"},
			Etag:           "W/\"abc\"",
		},
		RunPolicies: []*RunPolicy{
			{Kind: "code-scan-gate", Source: "cache", Etag: "\"g1\"", FallbackReason: "platform-unreachable"},
		},
	}
}

func TestFindingsUploadRequestUploadSetRoundTrip(t *testing.T) {
	in := uploadSetRequest()

	// vtproto writes, the reflection decoder reads.
	vt, err := in.MarshalVT()
	require.NoError(t, err)
	viaReflect := &FindingsUploadRequest{}
	require.NoError(t, proto.Unmarshal(vt, viaReflect))
	assert.True(t, proto.Equal(in, viaReflect), "reflection decode of vtproto bytes differs")

	// The reflection encoder writes, vtproto reads.
	std, err := proto.Marshal(in)
	require.NoError(t, err)
	viaVT := &FindingsUploadRequest{}
	require.NoError(t, viaVT.UnmarshalVT(std))
	assert.True(t, proto.Equal(in, viaVT), "vtproto decode of reflection bytes differs")

	assert.Equal(t, "0b5f2a52-6f0e-4a5e-9a39-7d7a1c6f3e10", viaVT.GetUploadSetId())
	assert.Equal(t, int32(1), viaVT.GetPartIndex())
	assert.Equal(t, int32(3), viaVT.GetPartCount())
	assert.Equal(t, int32(4123), viaVT.GetEligibleFindingsCount())
	assert.Equal(t, ScanRefKind_SCAN_REF_KIND_PULL_REQUEST, viaVT.GetScanRef().GetKind())
	assert.Equal(t, int64(4914), viaVT.GetScanRef().GetNumber())
	assert.True(t, viaVT.GetCodeOwnerRules()[1].GetOptional())
	assert.Equal(t, []string{"org-rule-7"}, viaVT.GetRunRules().GetSkipped())
	assert.Equal(t, "code-scan-gate", viaVT.GetRunPolicies()[0].GetKind())
	assert.True(t, viaVT.GetCodeOwnerRulesTruncated())
	assert.Equal(t, int32(9), viaVT.GetCodeOwnerRules()[1].GetLine())
	assert.True(t, viaVT.GetCodeOwnerRules()[2].GetExclusion())
	assert.Equal(t, "gitlab", viaVT.GetCodeOwnersDialect())
}

// TestFindingsUploadRequestFieldNumbers pins the wire numbers of the
// upload-set fields. The platform's copy of this message decodes them by
// number, and numbers 7, 8 and 10 to 12 are used by that copy, so a change
// here is a wire break, not a refactor.
func TestFindingsUploadRequestFieldNumbers(t *testing.T) {
	fields := (&FindingsUploadRequest{}).ProtoReflect().Descriptor().Fields()
	want := map[protoreflect.Name]protoreflect.FieldNumber{
		"findings":                   1,
		"source":                     2,
		"mondoo_enrichment":          3,
		"space_mrn":                  4,
		"create_assets":              5,
		"import_started_at":          6,
		"complete_kinds":             9,
		"scanned_components":         13,
		"reporter":                   14,
		"upload_set_id":              15,
		"part_index":                 16,
		"part_count":                 17,
		"eligible_findings_count":    18,
		"capped_reason":              19,
		"scan_ref":                   20,
		"code_owner_rules":           21,
		"run_rules":                  22,
		"run_policies":               23,
		"code_owner_rules_truncated": 24,
		"code_owners_dialect":        27,
	}
	assert.Equal(t, len(want), fields.Len(), "a field was added or removed; pin its number here")
	for name, num := range want {
		fd := fields.ByName(name)
		if assert.NotNil(t, fd, "field %s", name) {
			assert.Equal(t, num, fd.Number(), "field %s", name)
		}
	}
	for _, reserved := range []protoreflect.FieldNumber{7, 8, 10, 11, 12} {
		assert.Nil(t, fields.ByNumber(reserved), "field %d is used by the platform's copy of this message", reserved)
	}
}

// preUploadSetRequestType is FindingsUploadRequest as it was before fields
// 15 to 24: the current descriptor with those fields removed. It stands in
// for a reader built against the earlier contract.
func preUploadSetRequestType(t *testing.T) protoreflect.MessageType {
	t.Helper()
	fdp := protodesc.ToFileDescriptorProto(File_fex_proto)
	for _, m := range fdp.GetMessageType() {
		if m.GetName() != "FindingsUploadRequest" {
			continue
		}
		kept := m.Field[:0]
		for _, f := range m.GetField() {
			if f.GetNumber() < 15 {
				kept = append(kept, f)
			}
		}
		m.Field = kept
	}
	fd, err := protodesc.NewFile(fdp, protoregistry.GlobalFiles)
	require.NoError(t, err)
	return dynamicpb.NewMessageType(fd.Messages().ByName("FindingsUploadRequest"))
}

// TestFindingsUploadRequestUploadSetWireCompatibility checks that a reader
// built before the upload-set fields reads an upload that carries them, keeps
// every earlier field, and passes the new ones through as unknown fields.
func TestFindingsUploadRequestUploadSetWireCompatibility(t *testing.T) {
	oldType := preUploadSetRequestType(t)
	in := uploadSetRequest()

	data, err := in.MarshalVT()
	require.NoError(t, err)

	old := oldType.New().Interface()
	require.NoError(t, proto.Unmarshal(data, old))
	oldFields := old.ProtoReflect().Descriptor().Fields()
	assert.Equal(t, "xgrep", old.ProtoReflect().Get(oldFields.ByName("source")).String())
	assert.Equal(t, 1, old.ProtoReflect().Get(oldFields.ByName("findings")).List().Len())
	assert.Equal(t, 1, old.ProtoReflect().Get(oldFields.ByName("complete_kinds")).List().Len())
	assert.NotEmpty(t, old.ProtoReflect().GetUnknown(), "the new fields must reach an old reader as unknown fields")

	// An old reader that re-encodes the message keeps the new fields.
	passed, err := proto.Marshal(old)
	require.NoError(t, err)
	back := &FindingsUploadRequest{}
	require.NoError(t, back.UnmarshalVT(passed))
	assert.True(t, proto.Equal(in, back), "fields were lost passing through an old reader")

}

// TestCodeOwnerRuleFieldNumbers pins CodeOwnerRule's wire numbers. line and
// exclusion are what a GitLab file needs on top of pattern and owners: an
// exclusion clears ownership in its section, and line names the rule a
// finding's owners came from.
func TestCodeOwnerRuleFieldNumbers(t *testing.T) {
	fields := (&CodeOwnerRule{}).ProtoReflect().Descriptor().Fields()
	want := map[protoreflect.Name]protoreflect.FieldNumber{
		"pattern":   1,
		"owners":    2,
		"section":   3,
		"optional":  4,
		"line":      5,
		"exclusion": 6,
	}
	assert.Equal(t, len(want), fields.Len(), "a field was added or removed; pin its number here")
	for name, num := range want {
		fd := fields.ByName(name)
		if assert.NotNil(t, fd, "field %s", name) {
			assert.Equal(t, num, fd.Number(), "field %s", name)
		}
	}
}

// platformEolVex encodes a VulnerabilityExchange as the platform sends it for
// an end-of-life finding: field 21 holds the end-of-life details (kind = 1
// varint, product id = 2 string, cycle = 3 string, installed version = 4
// string, end-of-life date = 5 timestamp), not a timestamp.
func platformEolVex() []byte {
	var eolDate []byte
	eolDate = protowire.AppendTag(eolDate, 1, protowire.VarintType)
	eolDate = protowire.AppendVarint(eolDate, 1685577600)

	var eol []byte
	eol = protowire.AppendTag(eol, 1, protowire.VarintType)
	eol = protowire.AppendVarint(eol, 1)
	eol = protowire.AppendTag(eol, 2, protowire.BytesType)
	eol = protowire.AppendString(eol, "ubuntu")
	eol = protowire.AppendTag(eol, 3, protowire.BytesType)
	eol = protowire.AppendString(eol, "18.04")
	eol = protowire.AppendTag(eol, 4, protowire.BytesType)
	eol = protowire.AppendString(eol, "18.04")
	eol = protowire.AppendTag(eol, 5, protowire.BytesType)
	eol = protowire.AppendBytes(eol, eolDate)

	var vex []byte
	vex = protowire.AppendTag(vex, 2, protowire.BytesType)
	vex = protowire.AppendString(vex, "MONDOO-EOL-UBUNTU-18-04")
	vex = protowire.AppendTag(vex, 21, protowire.BytesType)
	vex = protowire.AppendBytes(vex, eol)
	return vex
}

func TestVulnerabilityExchangeIgnoresPlatformEolDetails(t *testing.T) {
	b := platformEolVex()

	var vt VulnerabilityExchange
	require.NoError(t, vt.UnmarshalVT(b))
	assert.Equal(t, "MONDOO-EOL-UBUNTU-18-04", vt.GetId())
	assert.Nil(t, vt.GetLastSeen())

	var std VulnerabilityExchange
	require.NoError(t, proto.Unmarshal(b, &std))
	assert.Equal(t, "MONDOO-EOL-UBUNTU-18-04", std.GetId())
	assert.Nil(t, std.GetLastSeen())
}

func TestVulnerabilityExchangeLastSeenRoundTrip(t *testing.T) {
	in := &VulnerabilityExchange{
		Id:       "CVE-2026-0001",
		LastSeen: timestamppb.New(time.Date(2026, 11, 29, 10, 30, 0, 500, time.UTC)),
	}

	b, err := in.MarshalVT()
	require.NoError(t, err)
	assert.True(t, hasWireField(b, 22), "last_seen must be on the wire as field 22")
	assert.False(t, hasWireField(b, 21), "field 21 is reserved")

	var vt VulnerabilityExchange
	require.NoError(t, vt.UnmarshalVT(b))
	assert.True(t, proto.Equal(in, &vt))

	var std VulnerabilityExchange
	require.NoError(t, proto.Unmarshal(b, &std))
	assert.True(t, proto.Equal(in, &std))
}

func hasWireField(msg []byte, want protowire.Number) bool {
	for len(msg) > 0 {
		num, typ, n := protowire.ConsumeTag(msg)
		if n < 0 {
			return false
		}
		msg = msg[n:]
		if num == want {
			return true
		}
		n = protowire.ConsumeFieldValue(num, typ, msg)
		if n < 0 {
			return false
		}
		msg = msg[n:]
	}
	return false
}

func TestFindingIdentities(t *testing.T) {
	// Synthetic: identity lists for a renamed check; no target involved.
	t.Run("id first then aliases in order", func(t *testing.T) {
		f := &FindingExchange{Id: "mhunt-dast-m-048", Aliases: []string{"zap-mhunt-dast-m-048", "zap-40019"}}
		assert.Equal(t, []string{"mhunt-dast-m-048", "zap-mhunt-dast-m-048", "zap-40019"}, FindingIdentities(f))
	})
	t.Run("drops empty values, repeats and an alias equal to the id", func(t *testing.T) {
		f := &FindingExchange{Id: "a", Aliases: []string{"", "a", "b", "b"}}
		assert.Equal(t, []string{"a", "b"}, FindingIdentities(f))
	})
	t.Run("no id still yields the aliases", func(t *testing.T) {
		f := &FindingExchange{Aliases: []string{"b"}}
		assert.Equal(t, []string{"b"}, FindingIdentities(f))
	})
	t.Run("nil finding", func(t *testing.T) {
		assert.Nil(t, FindingIdentities(nil))
	})
}

func TestFindingAliasesRoundTrip(t *testing.T) {
	// Synthetic: the aliases field survives the vtproto marshal path the upload uses.
	f := &FindingExchange{Id: "mhunt-dast-10038-1", Aliases: []string{"zap-10038-1"}}
	b, err := f.MarshalVT()
	require.NoError(t, err)
	var got FindingExchange
	require.NoError(t, got.UnmarshalVT(b))
	assert.Equal(t, []string{"zap-10038-1"}, got.GetAliases())
}
