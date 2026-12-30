// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	goplugin "github.com/hashicorp/go-plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/providers-sdk/v1/upstream/fex"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
)

// The end-to-end tests run a provider in a subprocess over go-plugin, the way
// the coordinator runs every installed provider: the test binary re-executes
// itself as the plugin (the pattern of providers-sdk/v1/plugin's transport
// tests). The provider streams through the callback server the host's broker
// serves, which is the path a real provider's findings take.

// findingsPluginEnv marks a re-execution of the test binary that serves the
// streaming test provider instead of running tests.
const findingsPluginEnv = "MQL_FINDINGS_PLUGIN_HELPER"

func TestMain(m *testing.M) {
	if os.Getenv(findingsPluginEnv) == "1" {
		goplugin.Serve(&goplugin.ServeConfig{
			HandshakeConfig: plugin.Handshake,
			Plugins:         map[string]goplugin.Plugin{"provider": &plugin.ProviderPluginImpl{Impl: newStreamingTestProvider()}},
			GRPCServer:      goplugin.DefaultGRPCServer,
			Logger:          hclog.NewNullLogger(),
		})
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// streamingTestProvider is a provider whose only resource streams findings.
// GetData runs one stream as its arguments say and answers with what the
// provider saw, as JSON.
type streamingTestProvider struct {
	*plugin.Service
	mu       sync.Mutex
	runtimes map[uint32]*plugin.Runtime
	lastID   uint32
}

func newStreamingTestProvider() *streamingTestProvider {
	return &streamingTestProvider{Service: plugin.NewService(), runtimes: map[uint32]*plugin.Runtime{}}
}

func (p *streamingTestProvider) ParseCLI(*plugin.ParseCLIReq) (*plugin.ParseCLIRes, error) {
	return &plugin.ParseCLIRes{}, nil
}

func (p *streamingTestProvider) Connect(req *plugin.ConnectReq, cb plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastID++
	p.runtimes[p.lastID] = &plugin.Runtime{Callback: cb}
	return &plugin.ConnectRes{Id: p.lastID, Name: "streaming", Asset: req.Asset}, nil
}

func (p *streamingTestProvider) MockConnect(req *plugin.ConnectReq, cb plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return p.Connect(req, cb)
}

// streamOutcome is what the provider saw while streaming.
type streamOutcome struct {
	Unsupported bool
	OpenCode    string
	OpenErr     string
	EmitErr     string
	CloseErr    string
	Counts      plugin.FindingStreamCounts
}

func (p *streamingTestProvider) GetData(req *plugin.DataReq) (*plugin.DataRes, error) {
	p.mu.Lock()
	rt := p.runtimes[req.Connection]
	p.mu.Unlock()
	if rt == nil {
		return nil, errors.New("unknown connection")
	}
	args := plugin.PrimitiveArgsToRawDataArgs(req.Args, rt)
	source, _ := args["source"].Value.(string)
	mode, _ := args["mode"].Value.(string)
	count, _ := args["count"].Value.(int64)

	var out streamOutcome
	s, err := rt.OpenFindings(source, "/scan")
	switch {
	case errors.Is(err, plugin.ErrFindingsUnsupported):
		out.Unsupported = true
	case err != nil:
		out.OpenCode = status.Code(err).String()
		out.OpenErr = err.Error()
	default:
		for i := range int(count) {
			if err := s.Emit(streamedFinding(source, i)); err != nil && out.EmitErr == "" {
				out.EmitErr = err.Error()
			}
		}
		if mode == "bad" {
			// No ref, another source's name, and no source name at all: the
			// first two are rejected, the third takes the stream's source.
			noRef := streamedFinding(source, -1)
			noRef.GetFex().Ref = ""
			other := streamedFinding("clamav", -2)
			unnamed := streamedFinding("", -3)
			for _, d := range []*fex.FindingDocument{noRef, other, unnamed} {
				_ = s.Emit(d)
			}
		}
		if mode != "noclose" {
			if err := s.Close(mode != "incomplete", "provider cancelled"); err != nil {
				out.CloseErr = err.Error()
			}
		} else {
			_ = s.Flush()
		}
		out.Counts = s.Counts()
	}

	raw, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return &plugin.DataRes{Data: llx.StringPrimitive(string(raw))}, nil
}

// streamedFinding builds the document a YARA-like provider would stream for
// match i, with the id and vocabulary of finding.exchange.
func streamedFinding(source string, i int) *fex.FindingDocument {
	ref := "rule_" + strconv.Itoa(i)
	path := "/scan/file_" + strconv.Itoa(i)
	severity, _ := fex.NormalizeFindingSeverity("info")
	return fex.FexToDocument(&fex.FindingExchange{
		Id:      fex.DeriveFindingID(ref, path, ""),
		Ref:     ref,
		Mrn:     "//assets.example/attacker-chosen",
		Summary: ref,
		Source:  &fex.Source{Name: source},
		Details: &fex.FindingDetail{
			Category: fex.FindingCategoryValue("malware"),
			Severity: &fex.Severity{Rating: fex.SeverityRatingValue(severity)},
		},
		Evidences: []*fex.Evidence{{Details: &fex.Evidence_File{File: &fex.File{Path: path}}}},
	})
}

// recordingSink keeps what it was given.
type recordingSink struct {
	mu      sync.Mutex
	err     error
	batches int
	docs    []*fex.FindingDocument
	sources map[string]int
}

func (s *recordingSink) WriteFindings(_ context.Context, source string, docs []*fex.FindingDocument) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	s.batches++
	s.docs = append(s.docs, docs...)
	if s.sources == nil {
		s.sources = map[string]int{}
	}
	s.sources[source] += len(docs)
	return nil
}

// startStreamingPlugin starts the test provider in a subprocess.
func startStreamingPlugin(t testing.TB) plugin.ProviderPlugin {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.Command(exe)
	cmd.Env = append(os.Environ(), findingsPluginEnv+"=1")

	client := goplugin.NewClient(&goplugin.ClientConfig{
		HandshakeConfig:  plugin.Handshake,
		Plugins:          plugin.PluginMap,
		Cmd:              cmd,
		AllowedProtocols: []goplugin.Protocol{goplugin.ProtocolGRPC},
		Logger:           hclog.NewNullLogger(),
		StartTimeout:     30 * time.Second,
	})
	t.Cleanup(client.Kill)
	rpc, err := client.Client()
	require.NoError(t, err)
	raw, err := rpc.Dispense("provider")
	require.NoError(t, err)
	return raw.(plugin.ProviderPlugin)
}

// connectStreaming connects the plugin to r as a provider that declares
// sources, and returns the connection id.
func connectStreaming(t testing.TB, r *Runtime, plug plugin.ProviderPlugin, id string, sources ...string) uint32 {
	t.Helper()
	conf := plugin.Provider{Name: id, ID: "go.mondoo.com/mql/providers/" + id, FindingSources: sources}
	require.NoError(t, r.UseInProcessProvider(conf, &resources.Schema{}, plug, nil))
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.providers[conf.ID].Connection.Id
}

func runStream(t testing.TB, plug plugin.ProviderPlugin, conn uint32, source string, count int, mode string) streamOutcome {
	t.Helper()
	res, err := plug.GetData(&plugin.DataReq{
		Connection: conn,
		Resource:   "stream",
		Args: map[string]*llx.Primitive{
			"source": llx.StringPrimitive(source),
			"count":  llx.IntPrimitive(int64(count)),
			"mode":   llx.StringPrimitive(mode),
		},
	})
	require.NoError(t, err)
	var out streamOutcome
	require.NoError(t, json.Unmarshal(res.Data.Value, &out))
	return out
}

func TestFindingStreams_EndToEnd(t *testing.T) {
	plug := startStreamingPlugin(t)

	t.Run("many batches arrive complete", func(t *testing.T) {
		sink := &recordingSink{}
		r := newCoordinator().NewRuntime()
		r.SetFindingsSink(sink)
		conn := connectStreaming(t, r, plug, "yara-test", "yara")

		out := runStream(t, plug, conn, "yara", 1000, "complete")
		assert.Equal(t, streamOutcome{Counts: plugin.FindingStreamCounts{Emitted: 1000, Accepted: 1000}}, out)

		// 1,000 documents at 256 per batch.
		assert.Equal(t, 4, sink.batches)
		require.Len(t, sink.docs, 1000)
		first := sink.docs[0].GetFex()
		assert.Equal(t, "yara", first.Source.Name)
		assert.Equal(t, fex.DeriveFindingID("rule_0", "/scan/file_0", ""), first.Id)
		assert.Equal(t, fex.SeverityRating_SEVERITY_RATING_NONE, first.Details.Severity.Rating)
		assert.Empty(t, first.Mrn, "the host clears provider-set identity")
		assert.Equal(t, "rule_999", sink.docs[999].GetFex().Ref)

		assert.Equal(t, []FindingSourceVerdict{{Source: "yara", Complete: true, Scopes: []string{"/scan"}, Streams: 1, Accepted: 1000}}, r.FinishFindings())
		assert.Empty(t, r.FinishFindings(), "FinishFindings resets the books")
	})

	t.Run("undeclared source is refused", func(t *testing.T) {
		r := newCoordinator().NewRuntime()
		r.SetFindingsSink(&recordingSink{})
		conn := connectStreaming(t, r, plug, "yara-test", "yara")

		out := runStream(t, plug, conn, "clamav", 1, "complete")
		assert.False(t, out.Unsupported)
		assert.Equal(t, codes.PermissionDenied.String(), out.OpenCode)
		assert.Contains(t, out.OpenErr, `does not declare the finding source "clamav"`)
		assert.Empty(t, r.FinishFindings(), "a refused stream opens no source")
	})

	t.Run("rejected documents make the source incomplete", func(t *testing.T) {
		sink := &recordingSink{}
		r := newCoordinator().NewRuntime()
		r.SetFindingsSink(sink)
		conn := connectStreaming(t, r, plug, "yara-test", "yara")

		out := runStream(t, plug, conn, "yara", 10, "bad")
		assert.Equal(t, plugin.FindingStreamCounts{Emitted: 13, Accepted: 11, Rejected: 2}, out.Counts)
		require.Len(t, sink.docs, 11)
		assert.Equal(t, "yara", sink.docs[10].GetFex().Source.Name, "a document without a source takes the stream's")

		v := r.FinishFindings()
		require.Len(t, v, 1)
		assert.False(t, v[0].Complete)
		assert.Equal(t, uint64(11), v[0].Accepted)
		assert.Equal(t, uint64(2), v[0].Rejected)
		assert.Contains(t, v[0].Reasons, "stream 1: 2 findings rejected")
	})

	t.Run("a stream never closed makes the source incomplete", func(t *testing.T) {
		r := newCoordinator().NewRuntime()
		r.SetFindingsSink(&recordingSink{})
		conn := connectStreaming(t, r, plug, "yara-test", "yara")

		out := runStream(t, plug, conn, "yara", 5, "noclose")
		assert.Equal(t, uint64(5), out.Counts.Accepted)
		v := r.FinishFindings()
		require.Len(t, v, 1)
		assert.False(t, v[0].Complete)
		assert.Equal(t, []string{"stream 1 from yara-test was not closed"}, v[0].Reasons)
	})

	t.Run("a stream closed incomplete makes the source incomplete", func(t *testing.T) {
		r := newCoordinator().NewRuntime()
		r.SetFindingsSink(&recordingSink{})
		conn := connectStreaming(t, r, plug, "yara-test", "yara")

		runStream(t, plug, conn, "yara", 5, "incomplete")
		v := r.FinishFindings()
		require.Len(t, v, 1)
		assert.False(t, v[0].Complete)
		assert.Equal(t, []string{"stream 1 closed incomplete: provider cancelled"}, v[0].Reasons)
	})

	t.Run("a sink error makes the source incomplete", func(t *testing.T) {
		r := newCoordinator().NewRuntime()
		r.SetFindingsSink(&recordingSink{err: errors.New("disk full")})
		conn := connectStreaming(t, r, plug, "yara-test", "yara")

		out := runStream(t, plug, conn, "yara", 300, "complete")
		assert.Contains(t, out.EmitErr, "disk full")
		assert.Empty(t, out.CloseErr, "the failure was reported by Emit already")

		v := r.FinishFindings()
		require.Len(t, v, 1)
		assert.False(t, v[0].Complete)
		assert.Equal(t, uint64(0), v[0].Accepted)
		// The failed batch counts as rejected; the documents after it were
		// never sent.
		assert.Equal(t, uint64(256), v[0].Rejected)
		assert.Contains(t, v[0].Reasons[0], "the sink failed: disk full")
	})

	t.Run("no sink means no stream", func(t *testing.T) {
		r := newCoordinator().NewRuntime()
		conn := connectStreaming(t, r, plug, "yara-test", "yara")

		out := runStream(t, plug, conn, "yara", 5, "complete")
		assert.Equal(t, streamOutcome{Unsupported: true}, out)
		assert.Empty(t, r.FinishFindings())
	})

	t.Run("a sink installed after Connect receives findings", func(t *testing.T) {
		// A host such as cnspec connects the asset's providers during discovery,
		// before it installs a sink for the asset.
		r := newCoordinator().NewRuntime()
		conn := connectStreaming(t, r, plug, "yara-test", "yara")

		sink := &recordingSink{}
		r.SetFindingsSink(sink)
		out := runStream(t, plug, conn, "yara", 300, "complete")
		assert.Equal(t, streamOutcome{Counts: plugin.FindingStreamCounts{Emitted: 300, Accepted: 300}}, out)
		assert.Equal(t, 2, sink.batches)
		assert.Len(t, sink.docs, 300)
		assert.Equal(t, []FindingSourceVerdict{{Source: "yara", Complete: true, Scopes: []string{"/scan"}, Streams: 1, Accepted: 300}}, r.FinishFindings())
	})

	t.Run("a refused stream does not hide a sink installed later", func(t *testing.T) {
		r := newCoordinator().NewRuntime()
		conn := connectStreaming(t, r, plug, "yara-test", "yara")

		out := runStream(t, plug, conn, "yara", 5, "complete")
		assert.Equal(t, streamOutcome{Unsupported: true}, out, "no sink yet")

		sink := &recordingSink{}
		r.SetFindingsSink(sink)
		out = runStream(t, plug, conn, "yara", 5, "complete")
		assert.Equal(t, streamOutcome{Counts: plugin.FindingStreamCounts{Emitted: 5, Accepted: 5}}, out)
		assert.Len(t, sink.docs, 5)

		// Removing the sink takes effect for the next stream.
		r.SetFindingsSink(nil)
		out = runStream(t, plug, conn, "yara", 5, "complete")
		assert.Equal(t, streamOutcome{Unsupported: true}, out)
		assert.Len(t, sink.docs, 5)
		v := r.FinishFindings()
		require.Len(t, v, 1)
		assert.Equal(t, uint64(5), v[0].Accepted)
		assert.False(t, v[0].Complete, "the refused stream's findings are missing from the source")
		assert.Equal(t, []string{"a stream was refused: no findings sink is installed"}, v[0].Reasons)
	})

	t.Run("one sink covers every provider of the runtime", func(t *testing.T) {
		sink := &recordingSink{}
		r := newCoordinator().NewRuntime()
		r.SetFindingsSink(sink)
		yara := connectStreaming(t, r, plug, "yara-test", "yara")
		clamav := connectStreaming(t, r, plug, "clamav-test", "clamav")

		runStream(t, plug, yara, "yara", 3, "complete")
		runStream(t, plug, clamav, "clamav", 2, "complete")
		// A provider cannot stream another provider's source.
		out := runStream(t, plug, clamav, "yara", 1, "complete")
		assert.Equal(t, codes.PermissionDenied.String(), out.OpenCode)

		assert.Equal(t, map[string]int{"yara": 3, "clamav": 2}, sink.sources)
		assert.Equal(t, []FindingSourceVerdict{
			{Source: "clamav", Complete: true, Scopes: []string{"/scan"}, Streams: 1, Accepted: 2},
			{Source: "yara", Complete: true, Scopes: []string{"/scan"}, Streams: 1, Accepted: 3},
		}, r.FinishFindings())
	})
}

// Host bookkeeping, without a provider in between.

func testRunningProvider(id string, sources ...string) *RunningProvider {
	return &RunningProvider{Name: id, ID: id, FindingSources: sources}
}

func TestFindingsState_Open(t *testing.T) {
	var f findingsState
	yara := testRunningProvider("p", "yara", "Bad Name")

	_, err := f.open(yara, &plugin.OpenFindingsReq{Source: "yara"})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "no sink installed")

	f.sink = &recordingSink{}
	res, err := f.open(yara, &plugin.OpenFindingsReq{Source: "yara"})
	require.NoError(t, err)
	assert.Equal(t, &plugin.OpenFindingsRes{
		StreamId: "1", MaxBatchDocs: 256, MaxBatchBytes: 1 << 20, MaxDocBytes: 64 << 10,
	}, res)

	// Synthetic: a declared source that is not a valid name is still refused.
	_, err = f.open(yara, &plugin.OpenFindingsReq{Source: "Bad Name"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	_, err = f.open(yara, &plugin.OpenFindingsReq{Source: ""})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = f.open(nil, &plugin.OpenFindingsReq{Source: "yara"})
	assert.Equal(t, codes.PermissionDenied, status.Code(err), "a callback not tied to a provider cannot stream")
}

func TestDeclaredFindingSources_Builtin(t *testing.T) {
	// A builtin provider's running instance is built by hand without its
	// sources; they are read from its config.
	conf := builtinProviders[BuiltinCoreID].Config
	old := conf.FindingSources
	conf.FindingSources = []string{"core-test"}
	t.Cleanup(func() { conf.FindingSources = old })

	assert.Equal(t, []string{"core-test"}, declaredFindingSources(&RunningProvider{ID: BuiltinCoreID}))
	assert.Equal(t, []string{"x"}, declaredFindingSources(&RunningProvider{ID: BuiltinCoreID, FindingSources: []string{"x"}}))
	assert.Nil(t, declaredFindingSources(nil))
}

func TestFindingsState_StreamBelongsToItsProvider(t *testing.T) {
	f := findingsState{sink: &recordingSink{}}
	a := testRunningProvider("a", "yara")
	b := testRunningProvider("b", "yara")
	res, err := f.open(a, &plugin.OpenFindingsReq{Source: "yara"})
	require.NoError(t, err)

	_, err = f.emit(context.Background(), b, &plugin.EmitFindingsReq{StreamId: res.StreamId})
	assert.Equal(t, codes.NotFound, status.Code(err))
	_, err = f.close(b, &plugin.CloseFindingsReq{StreamId: res.StreamId, Complete: true})
	assert.Equal(t, codes.NotFound, status.Code(err))

	_, err = f.close(a, &plugin.CloseFindingsReq{StreamId: res.StreamId, Complete: true})
	require.NoError(t, err)
	_, err = f.close(a, &plugin.CloseFindingsReq{StreamId: res.StreamId, Complete: true})
	assert.Equal(t, codes.FailedPrecondition, status.Code(err), "a stream closes once")
}

func TestFindingsState_BatchLimits(t *testing.T) {
	sink := &recordingSink{}
	r := &Runtime{}
	r.SetFindingsSink(sink)
	f := &r.findings
	p := testRunningProvider("p", "yara")

	// Synthetic: more documents than a batch may carry.
	res, err := f.open(p, &plugin.OpenFindingsReq{Source: "yara"})
	require.NoError(t, err)
	docs := make([]*fex.FindingDocument, plugin.FindingsMaxBatchDocs+1)
	for i := range docs {
		docs[i] = streamedFinding("yara", i)
	}
	_, err = f.emit(context.Background(), p, &plugin.EmitFindingsReq{StreamId: res.StreamId, Findings: docs})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	// Synthetic: documents under the per-document limit that add up to more
	// than a batch may carry.
	big := make([]*fex.FindingDocument, 20)
	for i := range big {
		big[i] = streamedFinding("yara", i)
		big[i].GetFex().Summary = string(make([]byte, 60<<10))
	}
	_, err = f.emit(context.Background(), p, &plugin.EmitFindingsReq{StreamId: res.StreamId, Findings: big})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	// Synthetic: one document over the per-document limit is rejected, the
	// rest of its batch is taken.
	over := streamedFinding("yara", 1)
	over.GetFex().Summary = string(make([]byte, plugin.FindingsMaxDocBytes))
	out, err := f.emit(context.Background(), p, &plugin.EmitFindingsReq{
		StreamId: res.StreamId, Findings: []*fex.FindingDocument{over, streamedFinding("yara", 2)},
	})
	require.NoError(t, err)
	assert.Equal(t, &plugin.EmitFindingsRes{Accepted: 1, Rejected: 1}, out)
	assert.Len(t, sink.docs, 1)

	v := r.FinishFindings()
	require.Len(t, v, 1)
	assert.False(t, v[0].Complete)
	assert.Equal(t, uint64(1), v[0].Accepted)
	assert.Equal(t, uint64(len(docs)+len(big)+1), v[0].Rejected)
}

func TestFindingsState_VexDocuments(t *testing.T) {
	sink := &recordingSink{}
	f := findingsState{sink: sink}
	p := testRunningProvider("p", "osv")
	res, err := f.open(p, &plugin.OpenFindingsReq{Source: "osv"})
	require.NoError(t, err)

	// Synthetic: a vulnerability with an id and no ref is taken; one without
	// an id, and an empty document, are not.
	ok := fex.VexToDocument(&fex.VulnerabilityExchange{Id: "CVE-2024-0001", Mrn: "//x"})
	noID := fex.VexToDocument(&fex.VulnerabilityExchange{})
	out, err := f.emit(context.Background(), p, &plugin.EmitFindingsReq{
		StreamId: res.StreamId, Findings: []*fex.FindingDocument{ok, noID, {}},
	})
	require.NoError(t, err)
	assert.Equal(t, &plugin.EmitFindingsRes{Accepted: 1, Rejected: 2}, out)
	require.Len(t, sink.docs, 1)
	assert.Equal(t, "osv", sink.docs[0].GetVex().Source.Name)
	assert.Empty(t, sink.docs[0].GetVex().Mrn)
}

func TestFindingsState_AfterFinish(t *testing.T) {
	r := &Runtime{}
	r.SetFindingsSink(&recordingSink{})
	p := testRunningProvider("p", "yara")
	res, err := r.findings.open(p, &plugin.OpenFindingsReq{Source: "yara"})
	require.NoError(t, err)
	require.Len(t, r.FinishFindings(), 1)

	_, err = r.findings.emit(context.Background(), p, &plugin.EmitFindingsReq{StreamId: res.StreamId})
	assert.Equal(t, codes.NotFound, status.Code(err), "a stream does not outlive the books it was opened in")

	// The sink stays: a new stream opens, numbered on.
	res, err = r.findings.open(p, &plugin.OpenFindingsReq{Source: "yara"})
	require.NoError(t, err)
	assert.Equal(t, "2", res.StreamId)
}

// blockingSink holds every write until release is closed, and says on entered
// when a write has started.
type blockingSink struct {
	entered chan struct{}
	release chan struct{}
}

func (s *blockingSink) WriteFindings(context.Context, string, []*fex.FindingDocument) error {
	s.entered <- struct{}{}
	<-s.release
	return nil
}

// Synthetic: the books are closed while the sink still writes a batch. No
// target showed this; it needs a scan that ends between a provider's batch
// and the sink's answer.
func TestFindingsState_FinishWaitsForBatchInFlight(t *testing.T) {
	sink := &blockingSink{entered: make(chan struct{}), release: make(chan struct{})}
	r := &Runtime{}
	r.SetFindingsSink(sink)
	p := testRunningProvider("p", "yara")
	res, err := r.findings.open(p, &plugin.OpenFindingsReq{Source: "yara"})
	require.NoError(t, err)

	emitted := make(chan error, 1)
	go func() {
		_, err := r.findings.emit(context.Background(), p, &plugin.EmitFindingsReq{
			StreamId: res.StreamId,
			Findings: []*fex.FindingDocument{streamedFinding("yara", 1)},
		})
		emitted <- err
	}()
	<-sink.entered

	finished := make(chan []FindingSourceVerdict, 1)
	go func() { finished <- r.FinishFindings() }()
	select {
	case v := <-finished:
		t.Fatalf("the books were closed while the sink was writing: %+v", v)
	case <-time.After(100 * time.Millisecond):
	}

	close(sink.release)
	require.NoError(t, <-emitted)
	verdicts := <-finished
	require.Len(t, verdicts, 1)
	assert.Equal(t, uint64(1), verdicts[0].Accepted, "the verdict counts the batch the sink took")
	assert.Equal(t, uint64(0), verdicts[0].Rejected)
}

// bufconnStreamingRuntime connects a plugin.Runtime to a host runtime over an
// in-memory gRPC connection, with the real generated client and server, for
// benchmarks that should not pay for process start-up.
func bufconnStreamingRuntime(tb testing.TB, sink FindingsSink) *plugin.Runtime {
	tb.Helper()
	r := &Runtime{}
	r.SetFindingsSink(sink)
	cb := &providerCallbacks{runtime: r, provider: testRunningProvider("bench", "yara")}

	listener := bufconn.Listen(4 << 20)
	server := grpc.NewServer()
	plugin.RegisterProviderCallbackServer(server, &plugin.GRPCProviderCallbackServer{Impl: cb})
	go func() { _ = server.Serve(listener) }()
	tb.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///callback", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	require.NoError(tb, err)
	tb.Cleanup(func() { _ = conn.Close() })
	return &plugin.Runtime{Callback: plugin.NewGRPCProviderCallbackClient(plugin.NewProviderCallbackClient(conn), true)}
}

type discardSink struct{}

func (discardSink) WriteFindings(context.Context, string, []*fex.FindingDocument) error { return nil }

// BenchmarkFindingStream measures emit throughput over the real generated
// gRPC client and server on an in-memory connection, with a sink that
// discards. It reports documents per second and the heap retained after the
// stream is closed, which is what the host keeps per finding.
func BenchmarkFindingStream(b *testing.B) {
	for _, n := range []int{10_000, 100_000} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			docs := make([]*fex.FindingDocument, n)
			for i := range docs {
				docs[i] = streamedFinding("yara", i)
			}
			rt := bufconnStreamingRuntime(b, discardSink{})

			var before, after runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			b.ResetTimer()
			for range b.N {
				s, err := rt.OpenFindings("yara", "")
				require.NoError(b, err)
				for _, d := range docs {
					require.NoError(b, s.Emit(d))
				}
				require.NoError(b, s.Close(true, ""))
			}
			b.StopTimer()
			runtime.GC()
			runtime.ReadMemStats(&after)
			b.ReportMetric(float64(n*b.N)/b.Elapsed().Seconds(), "docs/s")
			b.ReportMetric(float64(int64(after.HeapAlloc)-int64(before.HeapAlloc)), "retained-B")
			runtime.KeepAlive(docs)
		})
	}
}

// BenchmarkFindingStreamSubprocess is BenchmarkFindingStream across a real
// process boundary: the provider runs over go-plugin and builds its
// documents itself.
func BenchmarkFindingStreamSubprocess(b *testing.B) {
	plug := startStreamingPlugin(b)
	r := newCoordinator().NewRuntime()
	r.SetFindingsSink(discardSink{})
	conn := connectStreaming(b, r, plug, "yara-test", "yara")
	const n = 100_000
	b.ResetTimer()
	for range b.N {
		out := runStream(b, plug, conn, "yara", n, "complete")
		require.Equal(b, uint64(n), out.Counts.Accepted)
	}
	b.StopTimer()
	b.ReportMetric(float64(n*b.N)/b.Elapsed().Seconds(), "docs/s")
	_ = r.FinishFindings()
}

func TestFindingsState_Scopes(t *testing.T) {
	r := &Runtime{}
	r.SetFindingsSink(&recordingSink{})
	p := testRunningProvider("p", "yara")
	run := func(scope string) error {
		res, err := r.findings.open(p, &plugin.OpenFindingsReq{Source: "yara", Scope: scope})
		if err != nil {
			return err
		}
		_, err = r.findings.close(p, &plugin.CloseFindingsReq{StreamId: res.StreamId, Complete: true})
		return err
	}

	// A complete scan of /tmp says so, and only /tmp: the consumer must not
	// close findings elsewhere.
	require.NoError(t, run("/tmp"))
	assert.Equal(t, []FindingSourceVerdict{{Source: "yara", Complete: true, Scopes: []string{"/tmp"}, Streams: 1}}, r.FinishFindings())

	// Synthetic: a repeated scope is listed once, and one that says nothing is
	// kept as such.
	for _, scope := range []string{"/b", "/a", "/b", ""} {
		require.NoError(t, run(scope))
	}
	assert.Equal(t, []FindingSourceVerdict{{Source: "yara", Complete: true, Scopes: []string{"/b", "/a", ""}, Streams: 4}}, r.FinishFindings())

	// Synthetic: a scope over the limit is refused, and the source it was for is
	// incomplete.
	require.NoError(t, run("/a"))
	assert.Equal(t, codes.InvalidArgument, status.Code(run("/"+strings.Repeat("a", 4096))))
	v := r.FinishFindings()
	require.Len(t, v, 1)
	assert.False(t, v[0].Complete)
	assert.Equal(t, []string{"/a"}, v[0].Scopes)

	// Synthetic: more scopes than a verdict lists.
	for i := range 257 {
		require.NoError(t, run("/"+strconv.Itoa(i)))
	}
	v = r.FinishFindings()
	require.Len(t, v, 1)
	assert.False(t, v[0].Complete, "a scope is missing from the list")
	assert.Len(t, v[0].Scopes, 256)
}

func TestValidateFindings_InvalidUTF8(t *testing.T) {
	// Synthetic: a file name in Latin-1, "caf\xe9.txt", as a provider reads it
	// from a Linux file system, in every kind of field that holds text.
	const bad, want = "caf\xe9.txt", "caf\uFFFD.txt"
	doc := streamedFinding("yara", 1)
	f := doc.GetFex()
	f.Summary = bad
	f.Evidences[0].GetFile().Path = bad
	f.Affects = []*fex.Affects{{Component: &fex.Component{
		Id:          bad,
		Identifiers: map[string]string{bad: "k", "path": bad},
	}}}
	sub := streamedFinding("yara", 2).GetFex()
	sub.Summary = bad
	f.SubFindings = []*fex.FindingExchange{sub}
	_, err := proto.Marshal(doc)
	require.Error(t, err, "protobuf refuses the document as the provider sent it")

	accepted, rejected, _ := validateFindings("yara", []*fex.FindingDocument{doc})
	require.Len(t, accepted, 1)
	assert.Zero(t, rejected)
	_, err = proto.Marshal(accepted[0])
	require.NoError(t, err)
	assert.Equal(t, want, f.Summary)
	assert.Equal(t, want, f.Evidences[0].GetFile().Path)
	assert.Equal(t, want, f.Affects[0].Component.Id)
	assert.Equal(t, map[string]string{want: "k", "path": want}, f.Affects[0].Component.Identifiers)
	assert.Equal(t, want, f.SubFindings[0].Summary)

	// Synthetic: two ids that differ only in the invalid byte would become one,
	// so such a document is refused instead.
	badID := streamedFinding("yara", 3)
	badID.GetFex().Id = bad
	// Synthetic: a document that is over the limit only after the replacement.
	grown := streamedFinding("yara", 4)
	grown.GetFex().Summary = strings.Repeat("a\xe9", 30<<10)
	accepted, rejected, _ = validateFindings("yara", []*fex.FindingDocument{badID, grown})
	assert.Empty(t, accepted)
	assert.Equal(t, 2, rejected)
}

func TestValidateFindings_InvalidUTF8KeysCollide(t *testing.T) {
	// Synthetic: keys that become the same text once their invalid bytes are
	// replaced, beside a valid key that already has that text. Every value is
	// kept, under the same key in every run.
	for range 20 {
		doc := streamedFinding("yara", 1)
		c := &fex.Component{Identifiers: map[string]string{"a\x80": "first", "a\x81": "second", "a\uFFFD": "valid"}}
		doc.GetFex().Affects = []*fex.Affects{{Component: c}}
		accepted, _, _ := validateFindings("yara", []*fex.FindingDocument{doc})
		require.Len(t, accepted, 1)
		require.Equal(t, map[string]string{"a\uFFFD": "valid", "a\uFFFD_2": "first", "a\uFFFD_3": "second"}, c.Identifiers)
	}
}

func TestValidateFindings_SubFindings(t *testing.T) {
	// Synthetic: sub-findings that break the rules a finding of its own has.
	withSub := func(change func(*fex.FindingExchange)) *fex.FindingDocument {
		doc := streamedFinding("yara", 1)
		sub := streamedFinding("yara", 2).GetFex()
		change(sub)
		doc.GetFex().SubFindings = []*fex.FindingExchange{sub}
		return doc
	}
	for name, change := range map[string]func(*fex.FindingExchange){
		"no id":          func(f *fex.FindingExchange) { f.Id = "" },
		"no ref":         func(f *fex.FindingExchange) { f.Ref = "" },
		"another source": func(f *fex.FindingExchange) { f.Source.Name = "clamav" },
		"nested deeper": func(f *fex.FindingExchange) {
			f.SubFindings = []*fex.FindingExchange{streamedFinding("yara", 3).GetFex()}
		},
	} {
		accepted, rejected, _ := validateFindings("yara", []*fex.FindingDocument{withSub(change)})
		assert.Empty(t, accepted, name)
		assert.Equal(t, 1, rejected, name)
	}

	good := withSub(func(f *fex.FindingExchange) { f.Source = nil })
	accepted, rejected, _ := validateFindings("yara", []*fex.FindingDocument{good})
	require.Len(t, accepted, 1)
	assert.Zero(t, rejected)
	sub := good.GetFex().SubFindings[0]
	assert.Equal(t, "yara", sub.Source.Name, "a sub-finding without a source takes the stream's")
	assert.Empty(t, sub.Mrn, "the host clears provider-set identity")
}
