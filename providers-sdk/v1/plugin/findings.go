// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"errors"
	"fmt"
	"maps"

	"go.mondoo.com/mql/providers-sdk/v1/upstream/fex"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Finding streams (ADR-202612141344): a provider hands findings to the host as
// it produces them, beside the resource data path, without making each one an
// MQL resource.

// The limits a host hands out with every stream and enforces on every batch.
// They are defined once, here, for both sides: the host answers OpenFindings
// with them, and a stream falls back to them if a host answers with zero.
//
// A batch stays far below the 4 MiB a gRPC server accepts by default, which is
// what the host's callback server uses: go-plugin's broker starts it with no
// message size option.
const (
	// FindingsMaxBatchDocs is the most documents one EmitFindings call carries.
	FindingsMaxBatchDocs = 256
	// FindingsMaxBatchBytes is the most bytes of encoded documents one
	// EmitFindings call carries, counted as the sum of each document's encoded
	// size.
	FindingsMaxBatchBytes = 1 << 20
	// FindingsMaxDocBytes is the most bytes one encoded document may have.
	FindingsMaxDocBytes = 64 << 10
)

// ErrFindingsUnsupported means the host does not accept finding streams on
// this connection: it is too old to know the calls, has no sink installed, or
// the provider runs with a callback that cannot stream. A resource that streams
// treats it as "no stream" and reports that, rather than failing.
var ErrFindingsUnsupported = errors.New("the host does not accept finding streams on this connection")

// ErrFindingTooLarge is returned by FindingStream.Emit for a document whose
// encoded size is over the host's per-document limit. The document is not
// sent, and the stream closes incomplete.
var ErrFindingTooLarge = errors.New("finding document is larger than the host accepts")

// ErrFindingStreamClosed is returned by FindingStream.Emit and Flush after
// Close.
var ErrFindingStreamClosed = errors.New("finding stream is closed")

// FindingsCallback is the part of the host's callback that takes finding
// streams. It is separate from ProviderCallback so that implementations of
// ProviderCallback that predate it (test fakes, older hosts' in-process
// callbacks) keep compiling: Runtime.OpenFindings type-asserts the callback.
//
// A provider resource does not call it directly; it uses Runtime.OpenFindings.
type FindingsCallback interface {
	OpenFindings(req *OpenFindingsReq) (*OpenFindingsRes, error)
	EmitFindings(req *EmitFindingsReq) (*EmitFindingsRes, error)
	CloseFindings(req *CloseFindingsReq) (*CloseFindingsRes, error)
}

// FindingStream sends findings for one source to the host in batches.
//
// A FindingStream is not safe for concurrent use: emit from one goroutine, or
// open one stream per goroutine. Several streams may be open at once, on one
// runtime or across runtimes.
type FindingStream interface {
	// Emit adds one document to the current batch and sends the batch when it
	// reaches the host's limits. The document must not be changed afterwards.
	// An error from the host fails the stream: every later Emit returns it, and
	// Close reports the stream incomplete.
	Emit(doc *fex.FindingDocument) error
	// Flush sends the current batch, if any.
	Flush() error
	// Close flushes, then tells the host the stream is over. complete says the
	// provider produced every finding it meant to; it is sent as false if any
	// document was too large or any batch failed. It returns an error when the
	// final flush or the close call fails, not for a failure Emit or Flush
	// already returned. Close is idempotent: later calls return the first
	// call's result.
	Close(complete bool, reason string) error
	// AddStat adds n to a count the host records with the stream, such as
	// "files_scanned". The stream keeps "emitted", "accepted" and "rejected"
	// itself.
	AddStat(name string, n uint64)
	// Counts returns what the stream did so far.
	Counts() FindingStreamCounts
}

// FindingStreamCounts are a stream's counts, for the report resource a
// streaming provider returns.
type FindingStreamCounts struct {
	// Emitted counts the documents passed to Emit.
	Emitted uint64
	// Accepted and Rejected count what the host answered for the documents
	// sent so far.
	Accepted uint64
	Rejected uint64
	// Dropped counts the documents Emit refused before sending (too large).
	Dropped uint64
}

// OpenFindings opens a finding stream for source. scope says what the stream
// covers (for example the path a scan started at). The host passes it on in its
// verdict without interpreting it, and a consumer closes earlier findings only
// inside the scopes it lists: name everything the stream covers, and nothing it
// does not. An empty scope says nothing about what was covered. A scope is at
// most 4096 bytes long.
//
// It returns ErrFindingsUnsupported when the host does not accept finding
// streams on this connection. Any other error means the host refused this
// stream, for example a source the provider does not declare in its config.
func (r *Runtime) OpenFindings(source string, scope string) (FindingStream, error) {
	fc, ok := r.Callback.(FindingsCallback)
	if !ok || fc == nil {
		return nil, ErrFindingsUnsupported
	}
	res, err := fc.OpenFindings(&OpenFindingsReq{Source: source, Scope: scope})
	if err != nil {
		if errors.Is(err, ErrFindingsUnsupported) {
			return nil, err
		}
		switch status.Code(err) {
		// Unimplemented: an older host, or a callback server that cannot
		// stream. FailedPrecondition: the host has no sink right now, which a
		// provider learns only by asking. The answer is not remembered: the
		// host may install a sink before the next stream is opened.
		case codes.Unimplemented, codes.FailedPrecondition:
			return nil, fmt.Errorf("%w: %s", ErrFindingsUnsupported, status.Convert(err).Message())
		}
		return nil, err
	}
	if res.GetStreamId() == "" {
		return nil, errors.New("host opened a finding stream without an id")
	}
	return newFindingStream(fc, res), nil
}

type findingStream struct {
	cb       FindingsCallback
	id       string
	maxDocs  int
	maxBytes int
	maxDoc   int

	batch      []*fex.FindingDocument
	batchBytes int

	counts FindingStreamCounts
	stats  map[string]uint64

	// err is the first failure of a batch; it sticks.
	err      error
	closed   bool
	closeErr error
}

func newFindingStream(cb FindingsCallback, res *OpenFindingsRes) *findingStream {
	s := &findingStream{
		cb:       cb,
		id:       res.StreamId,
		maxDocs:  limitOr(res.MaxBatchDocs, FindingsMaxBatchDocs),
		maxBytes: limitOr(res.MaxBatchBytes, FindingsMaxBatchBytes),
		maxDoc:   limitOr(res.MaxDocBytes, FindingsMaxDocBytes),
		stats:    map[string]uint64{},
	}
	// A host that hands out a per-document limit above its batch limit could
	// never take such a document; hold documents to the smaller of the two.
	if s.maxDoc > s.maxBytes {
		s.maxDoc = s.maxBytes
	}
	s.batch = make([]*fex.FindingDocument, 0, s.maxDocs)
	return s
}

// limitOr returns the host's limit, or the default when the host gave none.
// It never exceeds the default: the defaults are what any host of this SDK
// enforces, and a larger value could only come from a misbehaving one.
func limitOr(v uint32, def int) int {
	if v == 0 || int(v) > def {
		return def
	}
	return int(v)
}

func (s *findingStream) Emit(doc *fex.FindingDocument) error {
	if s.closed {
		return ErrFindingStreamClosed
	}
	if s.err != nil {
		return s.err
	}
	s.counts.Emitted++
	size := doc.SizeVT()
	if size > s.maxDoc {
		s.counts.Dropped++
		return fmt.Errorf("%w: %d bytes, limit %d", ErrFindingTooLarge, size, s.maxDoc)
	}
	if len(s.batch) > 0 && s.batchBytes+size > s.maxBytes {
		if err := s.Flush(); err != nil {
			return err
		}
	}
	s.batch = append(s.batch, doc)
	s.batchBytes += size
	if len(s.batch) >= s.maxDocs {
		return s.Flush()
	}
	return nil
}

func (s *findingStream) Flush() error {
	if s.closed {
		return ErrFindingStreamClosed
	}
	return s.flush()
}

func (s *findingStream) flush() error {
	if s.err != nil {
		return s.err
	}
	if len(s.batch) == 0 {
		return nil
	}
	res, err := s.cb.EmitFindings(&EmitFindingsReq{StreamId: s.id, Findings: s.batch})
	// The batch is gone either way: a failed batch is not retried, because the
	// host may have written part of it, and it already counts the source
	// incomplete.
	sent := len(s.batch)
	clear(s.batch)
	s.batch = s.batch[:0]
	s.batchBytes = 0
	if err != nil {
		s.err = fmt.Errorf("failed to send %d findings to the host: %w", sent, err)
		return s.err
	}
	s.counts.Accepted += uint64(res.GetAccepted())
	s.counts.Rejected += uint64(res.GetRejected())
	return nil
}

func (s *findingStream) Close(complete bool, reason string) error {
	if s.closed {
		return s.closeErr
	}
	// An earlier failure was already returned by Emit or Flush; Close reports
	// only a failure of its own final flush.
	earlier := s.err
	flushErr := s.flush()
	if earlier != nil {
		flushErr = nil
	}
	s.closed = true

	if s.err != nil || s.counts.Dropped > 0 {
		if complete {
			complete = false
			switch {
			case s.err != nil:
				reason = s.err.Error()
			default:
				reason = fmt.Sprintf("%d findings were larger than the host accepts", s.counts.Dropped)
			}
		}
	}

	stats := maps.Clone(s.stats)
	stats["emitted"] = s.counts.Emitted
	stats["accepted"] = s.counts.Accepted
	stats["rejected"] = s.counts.Rejected
	if s.counts.Dropped > 0 {
		stats["dropped"] = s.counts.Dropped
	}

	_, err := s.cb.CloseFindings(&CloseFindingsReq{
		StreamId: s.id,
		Complete: complete,
		Reason:   reason,
		Stats:    stats,
	})
	s.batch = nil
	switch {
	case err != nil:
		s.closeErr = err
	default:
		s.closeErr = flushErr
	}
	return s.closeErr
}

func (s *findingStream) AddStat(name string, n uint64) {
	s.stats[name] += n
}

func (s *findingStream) Counts() FindingStreamCounts {
	return s.counts
}
