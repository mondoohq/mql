// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package fex

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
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

func TestComponentAttributionRoundTrip(t *testing.T) {
	c := &Component{
		Id:          "asset",
		Attribution: &Attribution{Basis: "guessed-name", Confidence: 0.15},
	}

	b, err := c.MarshalVT()
	require.NoError(t, err)
	// Field 4, wire type 2 (tag byte 0x22): basis is field 1, confidence is the
	// 64-bit field 2.
	msg := protowire.AppendTag(nil, 1, protowire.BytesType)
	msg = protowire.AppendString(msg, "guessed-name")
	msg = protowire.AppendTag(msg, 2, protowire.Fixed64Type)
	msg = protowire.AppendFixed64(msg, math.Float64bits(0.15))
	want := protowire.AppendTag([]byte("\x0a\x05asset"), 4, protowire.BytesType)
	want = protowire.AppendBytes(want, msg)
	assert.Equal(t, want, b)

	var got Component
	require.NoError(t, got.UnmarshalVT(b))
	assert.True(t, proto.Equal(c, &got))

	j, err := protojson.Marshal(c)
	require.NoError(t, err)
	assert.JSONEq(t, `{"id":"asset","attribution":{"basis":"guessed-name","confidence":0.15}}`, string(j))

	var fromJSON Component
	require.NoError(t, protojson.Unmarshal(j, &fromJSON))
	assert.True(t, proto.Equal(c, &fromJSON))

	// An unrated component has no attribution, which is not a rating of zero,
	// and encodes as it did before the field existed.
	without, err := (&Component{Id: "asset"}).MarshalVT()
	require.NoError(t, err)
	assert.Equal(t, []byte("\x0a\x05asset"), without)
	var unrated Component
	require.NoError(t, unrated.UnmarshalVT(without))
	assert.Nil(t, unrated.GetAttribution())
}
