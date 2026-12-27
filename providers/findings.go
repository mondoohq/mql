// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream/fex"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Finding streams, host side (ADR-202612141344).
//
// A provider opens a stream for one of the sources it declares, sends batches
// of FEX documents, and closes it. The runtime hands every accepted batch to
// the sink the host application installed and keeps one small entry per
// source and per stream, never anything per finding. FinishFindings closes the
// books and says, per source, whether the host observed it completely.

// FindingsSink receives the findings providers stream for one asset.
type FindingsSink interface {
	// WriteFindings is called synchronously from EmitFindings, with the
	// documents of one batch that passed validation. The runtime serialises
	// the calls: a sink sees one call at a time per runtime. An error fails
	// the batch and marks the source incomplete. The documents belong to the
	// sink once the call returns.
	//
	// Every document belongs to the asset of the runtime the sink is installed
	// on. The documents carry no asset identity the sink should trust.
	WriteFindings(ctx context.Context, source string, docs []*fex.FindingDocument) error
}

// FindingSourceVerdict is what the runtime observed for one finding source.
type FindingSourceVerdict struct {
	Source string
	// Complete is true only if every stream opened for the source was closed
	// complete, no batch failed, no document was rejected, and no stream was
	// refused after the first one opened. It speaks for Scopes only: a complete
	// source lets a consumer treat the absence of an earlier finding as its
	// resolution if one of the scopes covers that finding, and never otherwise.
	Complete bool
	// Scopes lists what the streams said they covered, each scope once, in the
	// order they were opened, for example the path a scan started at. An empty
	// string is a stream that did not say: a consumer cannot tell what it
	// covered. At most 256 scopes are listed; a scope that is left out makes the
	// source incomplete.
	Scopes []string
	// Streams counts the streams opened for the source.
	Streams int
	// Accepted counts the documents the sink took; Rejected those the runtime
	// refused, and those of failed batches.
	Accepted uint64
	Rejected uint64
	// Reasons say why the source is incomplete, at most one per stream.
	Reasons []string
}

// findingSourcePattern is the shape of a finding source name.
var findingSourcePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

type findingStreamState struct {
	source string
	// provider and providerID name the provider that opened the stream. Only
	// that provider may use it.
	provider   string
	providerID string
	closed     bool
}

type findingSourceState struct {
	streams  int
	accepted uint64
	rejected uint64
	// incomplete is set by anything that makes the source incomplete, with
	// the reasons beside it.
	incomplete bool
	reasons    []string
	// scopes are the distinct scopes of the source's streams.
	scopes []string
}

// addScope records what a stream covers.
func (s *findingSourceState) addScope(scope string) {
	if slices.Contains(s.scopes, scope) {
		return
	}
	if len(s.scopes) >= maxFindingScopes {
		s.fail(fmt.Sprintf("more than %d scopes", maxFindingScopes))
		return
	}
	s.scopes = append(s.scopes, scope)
}

func (s *findingSourceState) fail(reason string) {
	s.incomplete = true
	if len(s.reasons) < maxFindingReasons {
		s.reasons = append(s.reasons, reason)
	}
}

// maxFindingReasons bounds the reasons kept per source: a provider that
// opens thousands of streams must not grow the verdict without limit.
const maxFindingReasons = 16

// maxFindingScopes and maxFindingScopeBytes bound the scopes kept per source,
// for the same reason. The length is that of the longest path Linux takes.
const (
	maxFindingScopes     = 256
	maxFindingScopeBytes = 4096
)

// findingsState is the finding stream bookkeeping of one runtime. Its zero
// value has no sink and accepts no stream.
type findingsState struct {
	mu      sync.Mutex
	sink    FindingsSink
	nextID  uint64
	streams map[string]*findingStreamState
	sources map[string]*findingSourceState

	// writeMu serialises the sink calls, so a sink needs no locking of its own
	// (a SQLite writer takes one writer at a time anyway). It is never held
	// together with mu.
	writeMu sync.Mutex

	// emitting is held for reading by every batch from its stream lookup to
	// its last count, and for writing by FinishFindings while it takes the
	// books. A batch releases mu while it validates and writes, and keeps its
	// source's counters meanwhile: without this lock FinishFindings could
	// read those counters while the batch still changes them, and return a
	// verdict that misses a batch the sink has already stored. It is taken
	// before mu.
	emitting sync.RWMutex
}

// SetFindingsSink installs the sink that receives the findings providers
// stream for this runtime's asset. It covers every provider connected under
// this runtime, the main one and the peers a query starts beside it, whenever
// they were connected: the runtime tells every provider it connects that it
// implements finding streams (ConnectReq.FindingStreams), and decides whether
// a sink exists when a provider opens a stream. Install it any time before the
// query that streams. A nil sink uninstalls it. A sink takes effect for the
// streams opened after it is installed; a stream still open when the sink is
// removed fails on its next batch, and one open when the sink is replaced sends
// its next batches to the new sink.
func (r *Runtime) SetFindingsSink(sink FindingsSink) {
	r.findings.mu.Lock()
	r.findings.sink = sink
	r.findings.mu.Unlock()
}

// FinishFindings closes the books: it returns one verdict per source that had
// at least one stream opened, sorted by source, and resets the state, so the
// runtime can stream again for another scan. A stream that is still open, the
// provider crashed or the scan was cancelled, makes its source incomplete; any
// later call on it fails. The sink stays installed. It waits for the batches
// the sink is still writing, so the verdict counts every finding the sink took.
func (r *Runtime) FinishFindings() []FindingSourceVerdict {
	f := &r.findings
	// Wait for the batches in flight: each one is counted in the verdict, and
	// none holds a source's counters once the books are taken.
	f.emitting.Lock()
	f.mu.Lock()
	streams, sources := f.streams, f.sources
	f.streams, f.sources = nil, nil
	f.mu.Unlock()
	f.emitting.Unlock()

	// Order the unclosed streams by id, so the reasons read the same in every
	// run.
	ids := make([]string, 0, len(streams))
	for id := range streams {
		ids = append(ids, id)
	}
	slices.SortFunc(ids, func(a, b string) int {
		ai, _ := strconv.ParseUint(a, 10, 64)
		bi, _ := strconv.ParseUint(b, 10, 64)
		switch {
		case ai < bi:
			return -1
		case ai > bi:
			return 1
		}
		return 0
	})
	for _, id := range ids {
		st := streams[id]
		if st.closed {
			continue
		}
		if src := sources[st.source]; src != nil {
			src.fail("stream " + id + " from " + st.provider + " was not closed")
		}
	}

	res := make([]FindingSourceVerdict, 0, len(sources))
	for name, src := range sources {
		res = append(res, FindingSourceVerdict{
			Source:   name,
			Complete: !src.incomplete && src.rejected == 0,
			Scopes:   src.scopes,
			Streams:  src.streams,
			Accepted: src.accepted,
			Rejected: src.rejected,
			Reasons:  src.reasons,
		})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].Source < res[j].Source })
	return res
}

// declaredFindingSources returns the sources a running provider declares in
// its config. A builtin provider's instance is built by hand, so its
// declaration is read from its config.
func declaredFindingSources(p *RunningProvider) []string {
	if p == nil {
		return nil
	}
	if p.FindingSources != nil {
		return p.FindingSources
	}
	if b, ok := builtinProviders[p.ID]; ok && b.Config != nil {
		return b.Config.FindingSources
	}
	return nil
}

func (f *findingsState) open(provider *RunningProvider, req *plugin.OpenFindingsReq) (*plugin.OpenFindingsRes, error) {
	source := req.GetSource()
	if !findingSourcePattern.MatchString(source) {
		return nil, status.Errorf(codes.InvalidArgument, "finding source %q is not a valid source name", source)
	}
	if provider == nil {
		return nil, status.Error(codes.PermissionDenied, "finding streams need a provider that declares its finding sources")
	}
	if !slices.Contains(declaredFindingSources(provider), source) {
		return nil, status.Errorf(codes.PermissionDenied, "provider %s does not declare the finding source %q", provider.Name, source)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.sink == nil {
		// The source streamed before, so its verdict would hide what this
		// stream was going to report.
		if src := f.sources[source]; src != nil {
			src.fail("a stream was refused: no findings sink is installed")
		}
		return nil, status.Error(codes.FailedPrecondition, "no findings sink is installed for this asset")
	}
	scope := strings.ToValidUTF8(req.GetScope(), "\uFFFD")
	if len(scope) > maxFindingScopeBytes {
		if src := f.sources[source]; src != nil {
			src.fail("a stream was refused: its scope is too long")
		}
		return nil, status.Errorf(codes.InvalidArgument, "finding scope of %d bytes is over the limit of %d", len(scope), maxFindingScopeBytes)
	}
	if f.streams == nil {
		f.streams = map[string]*findingStreamState{}
		f.sources = map[string]*findingSourceState{}
	}
	f.nextID++
	id := strconv.FormatUint(f.nextID, 10)
	f.streams[id] = &findingStreamState{source: source, provider: provider.Name, providerID: provider.ID}
	src := f.sources[source]
	if src == nil {
		src = &findingSourceState{}
		f.sources[source] = src
	}
	src.streams++
	src.addScope(scope)
	log.Debug().Str("provider", provider.Name).Str("source", source).Str("scope", scope).Str("stream", id).Msg("opened finding stream")

	return &plugin.OpenFindingsRes{
		StreamId:      id,
		MaxBatchDocs:  plugin.FindingsMaxBatchDocs,
		MaxBatchBytes: plugin.FindingsMaxBatchBytes,
		MaxDocBytes:   plugin.FindingsMaxDocBytes,
	}, nil
}

// stream returns an open stream and the sink, or the status a provider gets
// for a stream it cannot use. A stream another provider opened reads as not
// open: stream ids are sequential, and a provider must not be able to write
// into a stream for a source it does not declare.
func (f *findingsState) stream(id string, provider *RunningProvider) (*findingStreamState, *findingSourceState, FindingsSink, error) {
	st := f.streams[id]
	if st == nil || provider == nil || st.providerID != provider.ID {
		return nil, nil, nil, status.Errorf(codes.NotFound, "finding stream %q is not open", id)
	}
	if st.closed {
		return nil, nil, nil, status.Errorf(codes.FailedPrecondition, "finding stream %q is closed", id)
	}
	return st, f.sources[st.source], f.sink, nil
}

func (f *findingsState) emit(ctx context.Context, provider *RunningProvider, req *plugin.EmitFindingsReq) (*plugin.EmitFindingsRes, error) {
	id := req.GetStreamId()
	f.emitting.RLock()
	defer f.emitting.RUnlock()
	f.mu.Lock()
	st, src, sink, err := f.stream(id, provider)
	if err != nil {
		f.mu.Unlock()
		return nil, err
	}
	docs := req.GetFindings()
	// A batch over the limits is the provider breaking the protocol, not a bad
	// document: refuse all of it.
	if len(docs) > plugin.FindingsMaxBatchDocs {
		src.rejected += uint64(len(docs))
		src.fail(fmt.Sprintf("stream %s sent %d findings in one batch, limit %d", id, len(docs), plugin.FindingsMaxBatchDocs))
		f.mu.Unlock()
		return nil, status.Errorf(codes.InvalidArgument, "batch of %d findings is over the limit of %d", len(docs), plugin.FindingsMaxBatchDocs)
	}
	if sink == nil {
		src.rejected += uint64(len(docs))
		src.fail("stream " + id + " sent findings after the sink was removed")
		f.mu.Unlock()
		return nil, status.Error(codes.FailedPrecondition, "no findings sink is installed for this asset")
	}
	source := st.source
	f.mu.Unlock()

	accepted, rejected, batchBytes := validateFindings(source, docs)
	if batchBytes > plugin.FindingsMaxBatchBytes {
		f.mu.Lock()
		src.rejected += uint64(len(docs))
		src.fail(fmt.Sprintf("stream %s sent %d bytes in one batch, limit %d", id, batchBytes, plugin.FindingsMaxBatchBytes))
		f.mu.Unlock()
		return nil, status.Errorf(codes.InvalidArgument, "batch of %d bytes is over the limit of %d", batchBytes, plugin.FindingsMaxBatchBytes)
	}

	var writeErr error
	if len(accepted) > 0 {
		f.writeMu.Lock()
		writeErr = sink.WriteFindings(ctx, source, accepted)
		f.writeMu.Unlock()
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	src.rejected += uint64(rejected)
	if rejected > 0 {
		src.fail(fmt.Sprintf("stream %s: %d findings rejected", id, rejected))
	}
	if writeErr != nil {
		src.rejected += uint64(len(accepted))
		src.fail("stream " + id + ": the sink failed: " + writeErr.Error())
		return nil, status.Errorf(codes.Internal, "failed to store findings: %v", writeErr)
	}
	src.accepted += uint64(len(accepted))
	return &plugin.EmitFindingsRes{Accepted: uint32(len(accepted)), Rejected: uint32(rejected)}, nil
}

// validateFindings returns the documents that may go to the sink for source,
// how many were refused, and the encoded size of the batch. A document is
// refused when it is empty, over the size limit, names another source, or has
// no id (or, for a finding, no ref). A finding is also refused when one of its
// sub-findings is, or has sub-findings of its own, which FEX does not support.
// An empty source name is set to the stream's source. The MRN, which Mondoo
// assigns, is cleared: a provider does not set the identity of what it reports.
//
// Text that is not valid UTF-8, such as a file name in another encoding, gets
// the replacement character: protobuf refuses to encode it, so one such finding
// would fail the upload of all others. An id is not changed, because two ids
// could become the same; a document with such an id is refused.
func validateFindings(source string, docs []*fex.FindingDocument) ([]*fex.FindingDocument, int, int) {
	accepted := make([]*fex.FindingDocument, 0, len(docs))
	rejected := 0
	batchBytes := 0
	var buf []byte
	for _, doc := range docs {
		size := doc.SizeVT()
		batchBytes += size
		if size > plugin.FindingsMaxDocBytes || !acceptFinding(source, doc) {
			rejected++
			continue
		}
		// Encoding is several times faster than walking the fields, so it finds
		// the few documents that need the walk.
		var err error
		if buf, err = (proto.MarshalOptions{}).MarshalAppend(buf[:0], doc); err != nil {
			sanitizeText(doc.ProtoReflect())
			// The replacement character can be longer than what it replaces.
			if doc.SizeVT() > plugin.FindingsMaxDocBytes {
				rejected++
				continue
			}
		}
		accepted = append(accepted, doc)
	}
	return accepted, rejected, batchBytes
}

func acceptFinding(source string, doc *fex.FindingDocument) bool {
	switch {
	case doc.GetFex() != nil:
		f := doc.GetFex()
		if !acceptFex(source, f) {
			return false
		}
		for _, sub := range f.SubFindings {
			if sub == nil || len(sub.SubFindings) > 0 || !acceptFex(source, sub) {
				return false
			}
		}
		return true
	case doc.GetVex() != nil:
		v := doc.GetVex()
		if !validFindingID(v.Id) || !claimSource(&v.Source, source) {
			return false
		}
		v.Mrn = ""
		return true
	}
	return false
}

// acceptFex checks one finding, without its sub-findings.
func acceptFex(source string, f *fex.FindingExchange) bool {
	if !validFindingID(f.Id) || f.Ref == "" || !claimSource(&f.Source, source) {
		return false
	}
	f.Mrn = ""
	return true
}

func validFindingID(id string) bool {
	return id != "" && utf8.ValidString(id)
}

// sanitizeText replaces what is not valid UTF-8 in every string of m and of the
// messages in it.
func sanitizeText(m protoreflect.Message) {
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsMap():
			sanitizeMap(fd, v.Map())
		case fd.IsList():
			list := v.List()
			for i := range list.Len() {
				if s, ok := sanitizeValue(fd, list.Get(i)); ok {
					list.Set(i, s)
				} else if fd.Message() != nil {
					sanitizeText(list.Get(i).Message())
				}
			}
		case fd.Message() != nil:
			sanitizeText(v.Message())
		default:
			if s, ok := sanitizeValue(fd, v); ok {
				m.Set(fd, s)
			}
		}
		return true
	})
}

func sanitizeMap(fd protoreflect.FieldDescriptor, entries protoreflect.Map) {
	// Entries are replaced after the walk: a map must not get new keys during it.
	var rekey []protoreflect.MapKey
	entries.Range(func(k protoreflect.MapKey, v protoreflect.Value) bool {
		if s, ok := sanitizeValue(fd.MapValue(), v); ok {
			entries.Set(k, s)
		} else if fd.MapValue().Message() != nil {
			sanitizeText(v.Message())
		}
		if fd.MapKey().Kind() == protoreflect.StringKind && !utf8.ValidString(k.String()) {
			rekey = append(rekey, k)
		}
		return true
	})
	// Two keys that differ only in their invalid bytes become the same text. The
	// later one gets a number, so that no value is lost; the keys are sorted, so
	// that it is the same one in every scan.
	slices.SortFunc(rekey, func(a, b protoreflect.MapKey) int { return strings.Compare(a.String(), b.String()) })
	for _, k := range rekey {
		v := entries.Get(k)
		entries.Clear(k)
		text := strings.ToValidUTF8(k.String(), "\uFFFD")
		key := protoreflect.ValueOfString(text).MapKey()
		for n := 2; entries.Has(key); n++ {
			key = protoreflect.ValueOfString(text + "_" + strconv.Itoa(n)).MapKey()
		}
		entries.Set(key, v)
	}
}

// sanitizeValue returns the replacement for a string value, and false when v is
// no string or needs none.
func sanitizeValue(fd protoreflect.FieldDescriptor, v protoreflect.Value) (protoreflect.Value, bool) {
	if fd.Kind() != protoreflect.StringKind || utf8.ValidString(v.String()) {
		return v, false
	}
	return protoreflect.ValueOfString(strings.ToValidUTF8(v.String(), "\uFFFD")), true
}

// claimSource accepts a document's source when it is the stream's, or sets it
// when the document names none.
func claimSource(s **fex.Source, source string) bool {
	if *s == nil {
		*s = &fex.Source{}
	}
	switch (*s).Name {
	case "":
		(*s).Name = source
		return true
	case source:
		return true
	}
	return false
}

func (f *findingsState) close(provider *RunningProvider, req *plugin.CloseFindingsReq) (*plugin.CloseFindingsRes, error) {
	id := req.GetStreamId()
	f.mu.Lock()
	defer f.mu.Unlock()
	st, src, _, err := f.stream(id, provider)
	if err != nil {
		return nil, err
	}
	st.closed = true
	if !req.GetComplete() {
		reason := req.GetReason()
		if reason == "" {
			reason = "the provider did not finish"
		}
		src.fail("stream " + id + " closed incomplete: " + reason)
	}
	log.Debug().Str("provider", st.provider).Str("source", st.source).Str("stream", id).
		Bool("complete", req.GetComplete()).Interface("stats", req.GetStats()).Msg("closed finding stream")
	return &plugin.CloseFindingsRes{}, nil
}

// The callback a provider is connected with takes its streams. A provider
// streams into the runtime it is connected under, so a sink on the asset's
// runtime covers the main provider and every peer.

func (p *providerCallbacks) OpenFindings(req *plugin.OpenFindingsReq) (*plugin.OpenFindingsRes, error) {
	if p.runtime == nil {
		return nil, status.Error(codes.FailedPrecondition, "no runtime for finding streams")
	}
	return p.runtime.findings.open(p.provider, req)
}

func (p *providerCallbacks) EmitFindings(req *plugin.EmitFindingsReq) (*plugin.EmitFindingsRes, error) {
	if p.runtime == nil {
		return nil, status.Error(codes.FailedPrecondition, "no runtime for finding streams")
	}
	return p.runtime.findings.emit(context.Background(), p.provider, req)
}

func (p *providerCallbacks) CloseFindings(req *plugin.CloseFindingsReq) (*plugin.CloseFindingsRes, error) {
	if p.runtime == nil {
		return nil, status.Error(codes.FailedPrecondition, "no runtime for finding streams")
	}
	return p.runtime.findings.close(p.provider, req)
}

var _ plugin.FindingsCallback = &providerCallbacks{}
