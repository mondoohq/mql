// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type blockingContextProvider struct {
	ProviderPlugin
	entered chan struct{}
	exited  chan struct{}
}

func (p *blockingContextProvider) GetDataContext(ctx context.Context, _ *DataReq) (*DataRes, error) {
	close(p.entered)
	<-ctx.Done()
	close(p.exited)
	return nil, status.FromContextError(ctx.Err()).Err()
}

func (p *blockingContextProvider) StoreDataContext(ctx context.Context, _ *StoreReq) (*StoreRes, error) {
	close(p.entered)
	<-ctx.Done()
	close(p.exited)
	return nil, status.FromContextError(ctx.Err()).Err()
}

func TestGRPCDataCallsForwardCancellation(t *testing.T) {
	for _, operation := range []string{"read", "write"} {
		t.Run(operation, func(t *testing.T) {
			provider := &blockingContextProvider{entered: make(chan struct{}), exited: make(chan struct{})}
			listener := bufconn.Listen(1 << 20)
			server := grpc.NewServer()
			RegisterProviderPluginServer(server, &GRPCServer{Impl: provider})
			go func() { _ = server.Serve(listener) }()
			t.Cleanup(server.Stop)
			conn, err := grpc.NewClient("passthrough:///provider", grpc.WithTransportCredentials(insecure.NewCredentials()),
				grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })
			client := &GRPCClient{client: NewProviderPluginClient(conn)}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() {
				var err error
				if operation == "read" {
					_, err = client.GetDataContext(ctx, &DataReq{})
				} else {
					_, err = client.StoreDataContext(ctx, &StoreReq{})
				}
				done <- err
			}()
			select {
			case <-provider.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("provider did not receive the request")
			}
			cancel()
			select {
			case err := <-done:
				require.Equal(t, codes.Canceled, status.Code(err))
			case <-time.After(5 * time.Second):
				t.Fatal("client ignored cancellation")
			}
			select {
			case <-provider.exited:
			case <-time.After(5 * time.Second):
				t.Fatal("server discarded the request context")
			}
		})
	}
}

// refusingInitProvider answers GetData the way Service.GetData does when a
// resource's init refuses: the init's error is the call's error, with no DataRes.
type refusingInitProvider struct {
	ProviderPlugin
	err error
}

func (p *refusingInitProvider) GetData(*DataReq) (*DataRes, error) {
	return nil, p.err
}

type refusingCallback struct {
	ProviderCallback
	err error
}

func (c *refusingCallback) GetData(*DataReq) (*DataRes, error) {
	return nil, c.err
}

func bufconnClient(t *testing.T, register func(*grpc.Server)) *grpc.ClientConn {
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	register(server)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///provider", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// An init that refuses with a classified error keeps its kind and permissions
// across the provider boundary, as a field's error does in its DataRes.
func TestGRPCGetDataKeepsTheInitErrorsKind(t *testing.T) {
	// Synthetic: the error talos.kernelParameter's init returns without os:admin.
	refusal := fmt.Errorf("talos.kernelParameter: %w", llx.Forbidden(
		errors.New("reading /proc/sys needs the os:admin role"), llx.WithPermissions("os:admin")))

	check := func(t *testing.T, err error) {
		var e *llx.Error
		require.True(t, errors.As(err, &e), "got %T: %v", err, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, e.Kind)
		assert.Equal(t, []string{"os:admin"}, e.Permissions)
		assert.Equal(t, "talos.kernelParameter: reading /proc/sys needs the os:admin role", err.Error())
	}

	t.Run("provider", func(t *testing.T) {
		conn := bufconnClient(t, func(s *grpc.Server) {
			RegisterProviderPluginServer(s, &GRPCServer{Impl: &refusingInitProvider{err: refusal}})
		})
		client := &GRPCClient{client: NewProviderPluginClient(conn)}
		_, err := client.GetData(&DataReq{Resource: "talos.kernelParameter"})
		check(t, err)
	})

	t.Run("callback", func(t *testing.T) {
		conn := bufconnClient(t, func(s *grpc.Server) {
			RegisterProviderCallbackServer(s, &GRPCProviderCallbackServer{Impl: &refusingCallback{err: refusal}})
		})
		client := &GRPCProviderCallbackClient{client: NewProviderCallbackClient(conn)}
		_, err := client.GetData(&DataReq{Resource: "talos.kernelParameter"})
		check(t, err)
	})

	// An unclassified error is still the plain status it always was.
	t.Run("unclassified", func(t *testing.T) {
		conn := bufconnClient(t, func(s *grpc.Server) {
			RegisterProviderPluginServer(s, &GRPCServer{Impl: &refusingInitProvider{err: errors.New("no such key")}})
		})
		client := &GRPCClient{client: NewProviderPluginClient(conn)}
		_, err := client.GetData(&DataReq{})
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Unknown, st.Code())
		assert.Equal(t, "no such key", st.Message())
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	})
}

func TestRecoverPanic(t *testing.T) {
	t.Run("recovers string panic", func(t *testing.T) {
		var err error
		func() {
			defer recoverPanic("TestMethod", &err)
			panic("something went wrong")
		}()

		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Internal, st.Code())
		assert.Equal(t, "panic in provider TestMethod: something went wrong", st.Message())
		assert.NotContains(t, st.Message(), "goroutine") // stack trace stays in log, not on the wire
	})

	// A runtime error, as a provider bug raises one. An index out of range is
	// raised by the runtime's bounds check; a nil pointer dereference would go
	// through a hardware fault and the OS exception handler, which on the
	// Windows runners intermittently crashed the test binary ("unexpected
	// return pc for sigtramp", "panic during panic") before recoverPanic ran.
	t.Run("recovers runtime error panic", func(t *testing.T) {
		var err error
		func() {
			defer recoverPanic("GetData", &err)
			var s []string
			i := len(t.Name()) // any index is out of range for an empty slice
			_ = s[i]
		}()

		require.Error(t, err)
		st, ok := status.FromError(err)
		require.True(t, ok)
		assert.Equal(t, codes.Internal, st.Code())
		assert.Contains(t, st.Message(), "panic in provider GetData: runtime error: index out of range")
	})

	t.Run("no panic leaves error nil", func(t *testing.T) {
		var err error
		func() {
			defer recoverPanic("TestMethod", &err)
			// no panic
		}()

		assert.NoError(t, err)
	})
}

// streamingHost is a host callback that takes finding streams. With noSink
// set it answers OpenFindings as a host without a findings sink does.
type streamingHost struct {
	ProviderCallback
	opened int
	calls  int
	noSink bool
}

func (h *streamingHost) OpenFindings(*OpenFindingsReq) (*OpenFindingsRes, error) {
	h.calls++
	if h.noSink {
		return nil, status.Error(codes.FailedPrecondition, "no findings sink is installed for this asset")
	}
	h.opened++
	return &OpenFindingsRes{StreamId: "1"}, nil
}

func (h *streamingHost) EmitFindings(req *EmitFindingsReq) (*EmitFindingsRes, error) {
	return &EmitFindingsRes{Accepted: uint32(len(req.Findings))}, nil
}

func (h *streamingHost) CloseFindings(*CloseFindingsReq) (*CloseFindingsRes, error) {
	return &CloseFindingsRes{}, nil
}

// dialCallbackServer serves impl as a host callback over an in-memory
// connection and returns the provider's client for it.
func dialCallbackServer(t *testing.T, impl ProviderCallback, findingStreams bool) *GRPCProviderCallbackClient {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	RegisterProviderCallbackServer(server, &GRPCProviderCallbackServer{Impl: impl})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///callback", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return NewGRPCProviderCallbackClient(NewProviderCallbackClient(conn), findingStreams)
}

func TestGRPCCallbackFindings(t *testing.T) {
	t.Run("host advertised streams", func(t *testing.T) {
		host := &streamingHost{}
		rt := &Runtime{Callback: dialCallbackServer(t, host, true)}
		s, err := rt.OpenFindings("yara", "")
		require.NoError(t, err)
		require.NoError(t, s.Close(true, ""))
		assert.Equal(t, 1, host.opened)
	})

	t.Run("host did not advertise streams", func(t *testing.T) {
		host := &streamingHost{}
		rt := &Runtime{Callback: dialCallbackServer(t, host, false)}
		_, err := rt.OpenFindings("yara", "")
		require.ErrorIs(t, err, ErrFindingsUnsupported)
		assert.Equal(t, 0, host.opened, "the provider must not call a host that did not advertise streams")
	})

	t.Run("host has no sink yet, then installs one", func(t *testing.T) {
		host := &streamingHost{noSink: true}
		rt := &Runtime{Callback: dialCallbackServer(t, host, true)}
		_, err := rt.OpenFindings("yara", "")
		require.ErrorIs(t, err, ErrFindingsUnsupported)

		// The refusal is not remembered: the next open asks the host again.
		host.noSink = false
		s, err := rt.OpenFindings("yara", "")
		require.NoError(t, err)
		require.NoError(t, s.Close(true, ""))
		assert.Equal(t, 2, host.calls)
		assert.Equal(t, 1, host.opened)
	})

	t.Run("host callback cannot stream", func(t *testing.T) {
		// A host whose callback implementation has no FindingsCallback answers
		// Unimplemented, as an older host's generated server does.
		rt := &Runtime{Callback: dialCallbackServer(t, oldCallback{}, true)}
		_, err := rt.OpenFindings("yara", "")
		require.ErrorIs(t, err, ErrFindingsUnsupported)
	})
}
