// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/upstream/fex"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// fakeFindingsHost records what a stream sends. It is the host's side of the
// protocol with no validation, so the tests see exactly what the SDK sent.
type fakeFindingsHost struct {
	ProviderCallback
	openErr  error
	emitErr  error
	limits   *OpenFindingsRes
	batches  [][]*fex.FindingDocument
	closes   []*CloseFindingsReq
	rejected uint32
}

func (h *fakeFindingsHost) OpenFindings(req *OpenFindingsReq) (*OpenFindingsRes, error) {
	if h.openErr != nil {
		return nil, h.openErr
	}
	if h.limits != nil {
		return h.limits, nil
	}
	return &OpenFindingsRes{StreamId: "1"}, nil
}

func (h *fakeFindingsHost) EmitFindings(req *EmitFindingsReq) (*EmitFindingsRes, error) {
	if h.emitErr != nil {
		return nil, h.emitErr
	}
	// The stream reuses its batch slice, so keep a copy.
	h.batches = append(h.batches, append([]*fex.FindingDocument(nil), req.Findings...))
	return &EmitFindingsRes{Accepted: uint32(len(req.Findings)) - h.rejected, Rejected: h.rejected}, nil
}

func (h *fakeFindingsHost) CloseFindings(req *CloseFindingsReq) (*CloseFindingsRes, error) {
	h.closes = append(h.closes, req)
	return &CloseFindingsRes{}, nil
}

// oldCallback implements only ProviderCallback, like a callback that predates
// finding streams.
type oldCallback struct{ ProviderCallback }

func testFinding(i int, summary string) *fex.FindingDocument {
	ref := "rule_" + strconv.Itoa(i)
	return fex.FexToDocument(&fex.FindingExchange{
		Id:      fex.DeriveFindingID(ref, "/tmp/f", ""),
		Ref:     ref,
		Summary: summary,
	})
}

func TestRuntimeOpenFindings_Unsupported(t *testing.T) {
	// A callback without FindingsCallback: an older in-process host or a test
	// fake.
	_, err := (&Runtime{Callback: oldCallback{}}).OpenFindings("yara", "")
	assert.ErrorIs(t, err, ErrFindingsUnsupported)

	// No callback at all.
	_, err = (&Runtime{}).OpenFindings("yara", "")
	assert.ErrorIs(t, err, ErrFindingsUnsupported)

	// The host answers that it has no sink, or does not know the call.
	for _, code := range []codes.Code{codes.FailedPrecondition, codes.Unimplemented} {
		host := &fakeFindingsHost{openErr: status.Error(code, "no")}
		_, err = (&Runtime{Callback: host}).OpenFindings("yara", "")
		assert.ErrorIs(t, err, ErrFindingsUnsupported, code.String())
	}

	// A refusal for this source is not "unsupported": the provider is told.
	host := &fakeFindingsHost{openErr: status.Error(codes.PermissionDenied, "not declared")}
	_, err = (&Runtime{Callback: host}).OpenFindings("yara", "")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrFindingsUnsupported)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))
}

func TestFindingStream_BatchesByCount(t *testing.T) {
	host := &fakeFindingsHost{limits: &OpenFindingsRes{StreamId: "7", MaxBatchDocs: 3}}
	s, err := (&Runtime{Callback: host}).OpenFindings("yara", "/tmp")
	require.NoError(t, err)

	for i := range 7 {
		require.NoError(t, s.Emit(testFinding(i, "")))
	}
	// Two full batches went out as they filled; the last one waits.
	require.Len(t, host.batches, 2)
	assert.Len(t, host.batches[0], 3)
	assert.Len(t, host.batches[1], 3)

	require.NoError(t, s.Close(true, ""))
	require.Len(t, host.batches, 3)
	assert.Len(t, host.batches[2], 1)
	assert.Equal(t, "rule_6", host.batches[2][0].GetFex().Ref)

	require.Len(t, host.closes, 1)
	c := host.closes[0]
	assert.Equal(t, "7", c.StreamId)
	assert.True(t, c.Complete)
	assert.Equal(t, uint64(7), c.Stats["emitted"])
	assert.Equal(t, uint64(7), c.Stats["accepted"])
	assert.Equal(t, FindingStreamCounts{Emitted: 7, Accepted: 7}, s.Counts())
}

func TestFindingStream_BatchesByBytes(t *testing.T) {
	doc := testFinding(0, strings.Repeat("x", 1000))
	size := doc.SizeVT()
	// Room for two documents per batch, not three.
	host := &fakeFindingsHost{limits: &OpenFindingsRes{StreamId: "1", MaxBatchBytes: uint32(2*size + size/2)}}
	s, err := (&Runtime{Callback: host}).OpenFindings("yara", "")
	require.NoError(t, err)

	for i := range 5 {
		require.NoError(t, s.Emit(testFinding(i, strings.Repeat("x", 1000))))
	}
	require.NoError(t, s.Flush())
	require.Len(t, host.batches, 3)
	assert.Len(t, host.batches[0], 2)
	assert.Len(t, host.batches[1], 2)
	assert.Len(t, host.batches[2], 1)
}

func TestFindingStream_TooLargeClosesIncomplete(t *testing.T) {
	host := &fakeFindingsHost{limits: &OpenFindingsRes{StreamId: "1", MaxDocBytes: 100}}
	s, err := (&Runtime{Callback: host}).OpenFindings("yara", "")
	require.NoError(t, err)

	require.NoError(t, s.Emit(testFinding(1, "small")))
	err = s.Emit(testFinding(2, strings.Repeat("x", 200)))
	require.ErrorIs(t, err, ErrFindingTooLarge)
	// The stream goes on after a document it refused.
	require.NoError(t, s.Emit(testFinding(3, "small")))

	require.NoError(t, s.Close(true, ""))
	require.Len(t, host.batches, 1)
	assert.Len(t, host.batches[0], 2)
	require.Len(t, host.closes, 1)
	assert.False(t, host.closes[0].Complete, "a dropped document makes the stream incomplete")
	assert.Contains(t, host.closes[0].Reason, "1 findings were larger")
	assert.Equal(t, uint64(1), host.closes[0].Stats["dropped"])
	assert.Equal(t, uint64(3), s.Counts().Emitted)
}

func TestFindingStream_EmitErrorSticks(t *testing.T) {
	host := &fakeFindingsHost{limits: &OpenFindingsRes{StreamId: "1", MaxBatchDocs: 1}}
	s, err := (&Runtime{Callback: host}).OpenFindings("yara", "")
	require.NoError(t, err)

	host.emitErr = errors.New("sink is full")
	err = s.Emit(testFinding(1, ""))
	require.ErrorContains(t, err, "sink is full")
	err = s.Emit(testFinding(2, ""))
	require.ErrorContains(t, err, "sink is full", "a failed stream keeps failing")

	require.NoError(t, s.Close(true, ""))
	require.Len(t, host.closes, 1)
	assert.False(t, host.closes[0].Complete)
	assert.Contains(t, host.closes[0].Reason, "sink is full")
}

func TestFindingStream_CloseIsIdempotent(t *testing.T) {
	host := &fakeFindingsHost{}
	s, err := (&Runtime{Callback: host}).OpenFindings("yara", "")
	require.NoError(t, err)
	s.AddStat("files_scanned", 4)
	s.AddStat("files_scanned", 1)

	require.NoError(t, s.Close(false, "cancelled"))
	require.NoError(t, s.Close(true, ""))
	require.Len(t, host.closes, 1)
	assert.False(t, host.closes[0].Complete)
	assert.Equal(t, "cancelled", host.closes[0].Reason)
	assert.Equal(t, uint64(5), host.closes[0].Stats["files_scanned"])

	assert.ErrorIs(t, s.Emit(testFinding(1, "")), ErrFindingStreamClosed)
	assert.ErrorIs(t, s.Flush(), ErrFindingStreamClosed)
}

func TestFindingStream_LimitsCappedAtDefaults(t *testing.T) {
	// Synthetic: a host handing out limits above what any host of this SDK
	// enforces, or none at all.
	s := newFindingStream(&fakeFindingsHost{}, &OpenFindingsRes{
		StreamId: "1", MaxBatchDocs: 1 << 20, MaxBatchBytes: 0, MaxDocBytes: 1 << 30,
	})
	assert.Equal(t, FindingsMaxBatchDocs, s.maxDocs)
	assert.Equal(t, FindingsMaxBatchBytes, s.maxBytes)
	assert.Equal(t, FindingsMaxDocBytes, s.maxDoc)

	// A per-document limit above the batch limit is held to the batch limit.
	s = newFindingStream(&fakeFindingsHost{}, &OpenFindingsRes{StreamId: "1", MaxBatchBytes: 1000, MaxDocBytes: 5000})
	assert.Equal(t, 1000, s.maxDoc)
}

func TestRuntimeOpenFindings_NoStreamID(t *testing.T) {
	host := &fakeFindingsHost{limits: &OpenFindingsRes{}}
	_, err := (&Runtime{Callback: host}).OpenFindings("yara", "")
	require.ErrorContains(t, err, "without an id")
}
