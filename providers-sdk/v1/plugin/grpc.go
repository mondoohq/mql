// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"bytes"
	"context"
	"errors"
	"runtime/debug"
	"time"
	"unicode/utf8"

	plugin "github.com/hashicorp/go-plugin"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/diagnostics"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	_ "google.golang.org/grpc/encoding/proto"
	"google.golang.org/grpc/status"
)

func init() {
	var x ProviderPlugin = &GRPCClient{}
	_ = x
	encoding.RegisterCodecV2(&Codec{
		fallback: encoding.GetCodecV2("proto"),
	})
}

// GRPCClient is an implementation of KV that talks over RPC.
type GRPCClient struct {
	broker *plugin.GRPCBroker
	client ProviderPluginClient
}

// Heartbeat sends one beat to the provider. The requested interval doubles as
// the call deadline: a beat that cannot be delivered within the window the
// provider is holding us to is worthless, and blocking on it forever would stop
// the beat stream entirely — which is precisely what makes the provider's
// watchdog reap a healthy process.
func (m *GRPCClient) Heartbeat(req *HeartbeatReq) (*HeartbeatRes, error) {
	if req.Interval == 0 {
		return m.client.Heartbeat(context.Background(), req)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(req.Interval))
	defer cancel()
	return m.client.Heartbeat(ctx, req)
}

func (m *GRPCClient) ParseCLI(req *ParseCLIReq) (*ParseCLIRes, error) {
	return m.client.ParseCLI(context.Background(), req)
}

func (m *GRPCClient) connect(req *ConnectReq, callback ProviderCallback) {
	helper := &GRPCProviderCallbackServer{Impl: callback}

	var s *grpc.Server
	serverFunc := func(opts []grpc.ServerOption) *grpc.Server {
		s = grpc.NewServer(opts...)
		RegisterProviderCallbackServer(s, helper)
		return s
	}

	brokerID := m.broker.NextId()
	req.CallbackServer = brokerID
	go m.broker.AcceptAndServe(brokerID, serverFunc)

	// Note: the reverse connection is not closed explicitly. It stays open
	// until the process is eventually stopped. Connect should only be called
	// once per connected asset, thus the reverse connection is also only
	// open for the duration of said connection.
	// In the future, we may want to explicitly disconnect and re-use providers.
}

func (m *GRPCClient) Connect(req *ConnectReq, callback ProviderCallback) (*ConnectRes, error) {
	m.connect(req, callback)
	res, err := m.client.Connect(context.Background(), req)
	return res, errorFromStatus(err)
}

func (m *GRPCClient) Disconnect(req *DisconnectReq) (*DisconnectRes, error) {
	return m.client.Disconnect(context.Background(), req)
}

func (m *GRPCClient) MockConnect(req *ConnectReq, callback ProviderCallback) (*ConnectRes, error) {
	m.connect(req, callback)
	res, err := m.client.MockConnect(context.Background(), req)
	return res, errorFromStatus(err)
}

func (m *GRPCClient) Shutdown(req *ShutdownReq) (*ShutdownRes, error) {
	return m.client.Shutdown(context.Background(), req)
}

func (m *GRPCClient) GetData(req *DataReq) (*DataRes, error) {
	return m.GetDataContext(context.Background(), req)
}

func (m *GRPCClient) GetDataContext(ctx context.Context, req *DataReq) (*DataRes, error) {
	res, err := m.client.GetData(ctx, req)
	return res, errorFromStatus(err)
}

func (m *GRPCClient) StoreData(req *StoreReq) (*StoreRes, error) {
	return m.StoreDataContext(context.Background(), req)
}

func (m *GRPCClient) StoreDataContext(ctx context.Context, req *StoreReq) (*StoreRes, error) {
	return m.client.StoreData(ctx, req)
}

func (m *GRPCClient) Translations(req *TranslationsReq) (*TranslationsRes, error) {
	return m.client.Translations(context.Background(), req)
}

func (m *GRPCClient) ResolveAsset(req *ResolveAssetReq) (*ResolveAssetRes, error) {
	return m.client.ResolveAsset(context.Background(), req)
}

// diagnosticsTimeout bounds a Diagnostics call. Stopping writes the profiles
// to disk, which can take a few seconds for a large heap; a provider that
// does not answer in this time is reported without diagnostics rather than
// holding up the caller's shutdown.
const diagnosticsTimeout = 30 * time.Second

// Diagnostics implements DiagnosticsClient. A provider built before the RPC
// existed answers with codes.Unimplemented.
func (m *GRPCClient) Diagnostics(req *DiagnosticsReq) (*DiagnosticsRes, error) {
	ctx, cancel := context.WithTimeout(context.Background(), diagnosticsTimeout)
	defer cancel()
	return m.client.Diagnostics(ctx, req)
}

// recoverPanic converts a panic into a gRPC Internal error. The full stack
// trace is logged locally; only a short message is sent over the wire.
// The message is prefixed with "panic in provider " so the caller can
// distinguish recovered panics from other Internal errors.
func recoverPanic(method string, retErr *error) {
	if r := recover(); r != nil {
		stack := debug.Stack()
		log.Error().Str("method", method).Interface("panic", r).Str("stack", string(stack)).Msg("recovered panic in provider")
		*retErr = status.Errorf(codes.Internal, "panic in provider %s: %v", method, r)
	}
}

// Here is the gRPC server that GRPCClient talks to.
type GRPCServer struct {
	// This is the real implementation
	Impl   ProviderPlugin
	broker *plugin.GRPCBroker
	UnimplementedProviderPluginServer
}

// requestTracker is implemented by every provider service that embeds
// *plugin.Service. It lets us tell the heartbeat watchdog that the parent
// process is alive because it is, right now, waiting on us.
type requestTracker interface {
	TrackRequest() func()
}

// trackRequest marks a request as in flight and returns the function that marks
// it as done. Heartbeat and Shutdown are deliberately not tracked: the former is
// the liveness signal itself, the latter means we are going away anyway.
func (m *GRPCServer) trackRequest() func() {
	if t, ok := m.Impl.(requestTracker); ok {
		return t.TrackRequest()
	}
	return func() {}
}

func (m *GRPCServer) Heartbeat(ctx context.Context, req *HeartbeatReq) (*HeartbeatRes, error) {
	return m.Impl.Heartbeat(req)
}

func (m *GRPCServer) Translations(ctx context.Context, req *TranslationsReq) (resp *TranslationsRes, err error) {
	defer recoverPanic("Translations", &err)
	defer m.trackRequest()()
	return m.Impl.Translations(req)
}

func (m *GRPCServer) ResolveAsset(ctx context.Context, req *ResolveAssetReq) (resp *ResolveAssetRes, err error) {
	defer recoverPanic("ResolveAsset", &err)
	defer m.trackRequest()()
	return m.Impl.ResolveAsset(req)
}

// Diagnostics is answered here for the whole process rather than by the
// provider implementation: counters and profiles belong to the process.
func (m *GRPCServer) Diagnostics(ctx context.Context, req *DiagnosticsReq) (resp *DiagnosticsRes, err error) {
	defer recoverPanic("Diagnostics", &err)
	defer m.trackRequest()()
	return HandleDiagnostics(req), nil
}

func (m *GRPCServer) ParseCLI(ctx context.Context, req *ParseCLIReq) (resp *ParseCLIRes, err error) {
	defer m.trackRequest()()
	defer recoverPanic("ParseCLI", &err)
	return m.Impl.ParseCLI(req)
}

func (m *GRPCServer) Connect(ctx context.Context, req *ConnectReq) (resp *ConnectRes, err error) {
	defer m.trackRequest()()
	defer recoverPanic("Connect", &err)
	ReadFeatures(req.Features)
	conn, err := m.dialCallback(req.CallbackServer)
	if err != nil {
		return nil, err
	}

	// Note: we do not close the connection from this side. It will get closed
	// when the plugin caller decides to kill the process.

	a := &GRPCProviderCallbackClient{client: NewProviderCallbackClient(conn), findingStreams: req.FindingStreams}
	res, err := m.Impl.Connect(req, a)
	if err != nil {
		// Normalize here rather than trusting every provider to wrap in a fixed
		// order: this runs in the provider process, so errors.Is sees the
		// sentinel the provider actually wrapped (ADR 045).
		return nil, normalizeConnectError(err)
	}
	return res, nil
}

// errNoCallbackBroker is returned when a server has no broker to dial the
// caller's callback server through.
var errNoCallbackBroker = errors.New("provider has no broker for the callback connection")

// dialCallback opens the connection to the caller's callback server. A
// missing broker is an error, not a nil dereference: on Windows the runtime
// turns that fault into a panic only through the exception handler, which
// can crash the process instead.
func (m *GRPCServer) dialCallback(id uint32) (*grpc.ClientConn, error) {
	if m.broker == nil {
		return nil, errNoCallbackBroker
	}
	return m.broker.Dial(id)
}

func (m *GRPCServer) Disconnect(ctx context.Context, req *DisconnectReq) (resp *DisconnectRes, err error) {
	defer m.trackRequest()()
	defer recoverPanic("Disconnect", &err)
	return m.Impl.Disconnect(req)
}

func (m *GRPCServer) MockConnect(ctx context.Context, req *ConnectReq) (resp *ConnectRes, err error) {
	defer m.trackRequest()()
	defer recoverPanic("MockConnect", &err)
	ReadFeatures(req.Features)
	conn, err := m.dialCallback(req.CallbackServer)
	if err != nil {
		return nil, err
	}

	// Note: we do not close the connection from this side. It will get closed
	// when the plugin caller decides to kill the process.

	a := &GRPCProviderCallbackClient{client: NewProviderCallbackClient(conn), findingStreams: req.FindingStreams}
	res, err := m.Impl.MockConnect(req, a)
	if err != nil {
		// Normalize here rather than trusting every provider to wrap in a fixed
		// order: this runs in the provider process, so errors.Is sees the
		// sentinel the provider actually wrapped (ADR 045).
		return nil, normalizeConnectError(err)
	}
	return res, nil
}

func (m *GRPCServer) Shutdown(ctx context.Context, req *ShutdownReq) (resp *ShutdownRes, err error) {
	defer recoverPanic("Shutdown", &err)
	resp, err = m.Impl.Shutdown(req)
	// The caller kills the process right after Shutdown returns. Stop
	// diagnostics here, after the provider's own shutdown work, so a CPU
	// profile that is still running is flushed to disk instead of left
	// truncated. A caller that wanted the counters has already asked for
	// them; this only matters for the profiles.
	if diagnostics.Enabled() {
		diagnostics.Stop()
	}
	return resp, err
}

func (m *GRPCServer) GetData(ctx context.Context, req *DataReq) (resp *DataRes, err error) {
	defer m.trackRequest()()
	defer recoverPanic("GetData", &err)
	resp, err = GetDataContext(ctx, m.Impl, req)
	if err != nil {
		return nil, classifyStatus(err)
	}
	sanitizeDataRes(resp)
	return resp, nil
}

func (m *GRPCServer) StoreData(ctx context.Context, req *StoreReq) (resp *StoreRes, err error) {
	defer m.trackRequest()()
	defer recoverPanic("StoreData", &err)
	return StoreDataContext(ctx, m.Impl, req)
}

// GRPCProviderCallbackClient is an implementation of ProviderCallback that
// talks over RPC. It also implements FindingsCallback.
type GRPCProviderCallbackClient struct {
	client ProviderCallbackClient
	// findingStreams is the host's ConnectReq.FindingStreams: the host
	// implements the finding stream calls. Without it, OpenFindings does not
	// call the host, which may not implement the call at all. With it, the
	// host answers each OpenFindings for the sink it has at that moment, so a
	// refusal (no sink yet) is not remembered: a sink the host installs later
	// takes the next stream, at the cost of one refused call per OpenFindings
	// on a host that never installs one.
	findingStreams bool
}

// NewGRPCProviderCallbackClient wraps a callback connection. findingStreams
// is what the host advertised in ConnectReq.FindingStreams.
func NewGRPCProviderCallbackClient(client ProviderCallbackClient, findingStreams bool) *GRPCProviderCallbackClient {
	return &GRPCProviderCallbackClient{client: client, findingStreams: findingStreams}
}

var _ FindingsCallback = &GRPCProviderCallbackClient{}

func (m *GRPCProviderCallbackClient) OpenFindings(req *OpenFindingsReq) (*OpenFindingsRes, error) {
	if !m.findingStreams {
		return nil, ErrFindingsUnsupported
	}
	return m.client.OpenFindings(context.Background(), req)
}

func (m *GRPCProviderCallbackClient) EmitFindings(req *EmitFindingsReq) (*EmitFindingsRes, error) {
	return m.client.EmitFindings(context.Background(), req)
}

func (m *GRPCProviderCallbackClient) CloseFindings(req *CloseFindingsReq) (*CloseFindingsRes, error) {
	return m.client.CloseFindings(context.Background(), req)
}

func (m *GRPCProviderCallbackClient) Collect(req *DataRes) error {
	_, err := m.client.Collect(context.Background(), req)
	return err
}

func (m *GRPCProviderCallbackClient) GetRecording(req *DataReq) (*ResourceData, error) {
	return m.client.GetRecording(context.Background(), req)
}

func (m *GRPCProviderCallbackClient) GetData(req *DataReq) (*DataRes, error) {
	resp, err := m.client.GetData(context.Background(), req)
	if err != nil {
		return nil, errorFromStatus(err)
	}
	sanitizeDataRes(resp)
	return resp, nil
}

// Here is the gRPC server that GRPCClient talks to.
type GRPCProviderCallbackServer struct {
	// This is the real implementation
	Impl ProviderCallback
	UnsafeProviderCallbackServer
}

var empty CollectRes

func (m *GRPCProviderCallbackServer) Collect(ctx context.Context, req *DataRes) (resp *CollectRes, err error) {
	return &empty, m.Impl.Collect(req)
}

func (m *GRPCProviderCallbackServer) GetRecording(ctx context.Context, req *DataReq) (resp *ResourceData, err error) {
	return m.Impl.GetRecording(req)
}

func (m *GRPCProviderCallbackServer) GetData(ctx context.Context, req *DataReq) (resp *DataRes, err error) {
	resp, err = m.Impl.GetData(req)
	if err != nil {
		return nil, classifyStatus(err)
	}
	sanitizeDataRes(resp)
	return resp, nil
}

// findings returns the implementation's FindingsCallback, or an Unimplemented
// status when it has none, which is what a provider reads as "no stream".
func (m *GRPCProviderCallbackServer) findings() (FindingsCallback, error) {
	fc, ok := m.Impl.(FindingsCallback)
	if !ok || fc == nil {
		return nil, status.Error(codes.Unimplemented, "this host does not accept finding streams")
	}
	return fc, nil
}

func (m *GRPCProviderCallbackServer) OpenFindings(ctx context.Context, req *OpenFindingsReq) (*OpenFindingsRes, error) {
	fc, err := m.findings()
	if err != nil {
		return nil, err
	}
	return fc.OpenFindings(req)
}

func (m *GRPCProviderCallbackServer) EmitFindings(ctx context.Context, req *EmitFindingsReq) (*EmitFindingsRes, error) {
	fc, err := m.findings()
	if err != nil {
		return nil, err
	}
	return fc.EmitFindings(req)
}

func (m *GRPCProviderCallbackServer) CloseFindings(ctx context.Context, req *CloseFindingsReq) (*CloseFindingsRes, error) {
	fc, err := m.findings()
	if err != nil {
		return nil, err
	}
	return fc.CloseFindings(req)
}

func sanitizeDataRes(res *DataRes) {
	if res == nil {
		return
	}
	res.Error = sanitizeUtf8(res.Error)
	if res.Data == nil {
		return
	}
}

func sanitizeUtf8(s string) string {
	// This is a workaround for the fact that some providers
	// return can non-UTF8 strings on Windows. We need to sanitize them
	// to avoid issues with gRPC serialization.
	if utf8.ValidString(s) {
		return s
	}
	var buf bytes.Buffer
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			// Invalid byte, skip it
			i++
			continue
		}
		buf.WriteRune(r)
		i += size
	}
	return buf.String()
}

// normalizeConnectError puts a Connect outcome the caller has to recognize, a
// no-match (ADR 045) or a classified failure (ADR 046), into its wire form, and
// leaves every other error exactly as the provider wrote it.
func normalizeConnectError(err error) error {
	if errors.Is(err, ErrNoMatch) {
		return NoMatchStatus(err)
	}
	return classifyStatus(err)
}

// classifyStatus puts a classified failure (ADR 046) into its wire form and
// leaves every other error exactly as the provider wrote it. GetData needs it
// for a resource whose init refuses: that failure is the call's error, not a
// DataRes, and a bare error crosses gRPC as its message only.
func classifyStatus(err error) error {
	if detail := llx.ErrorDetailOf(err); detail != nil {
		return classifiedStatus(err, detail)
	}
	return err
}
