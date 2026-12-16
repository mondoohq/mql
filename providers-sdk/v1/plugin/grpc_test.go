// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"context"
	"errors"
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

// bufconnClient serves provider over an in-memory gRPC connection and returns
// the client side, the way mql talks to a provider process.
func bufconnClient(t *testing.T, provider ProviderPlugin) *GRPCClient {
	t.Helper()
	listener := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	RegisterProviderPluginServer(server, &GRPCServer{Impl: provider})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	conn, err := grpc.NewClient("passthrough:///provider", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return listener.Dial() }))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return &GRPCClient{client: NewProviderPluginClient(conn)}
}

// failingDataProvider answers every GetData with err, as a resource init that
// refuses to create the resource does.
type failingDataProvider struct {
	ProviderPlugin
	err error
}

func (p *failingDataProvider) GetData(*DataReq) (*DataRes, error) {
	return nil, p.err
}

func TestGRPCGetDataKeepsTheErrorKind(t *testing.T) {
	// Synthetic: the error talos.kernelParameter's init returns when the
	// talosconfig has the os:reader role and the parameter needs /proc/sys.
	refused := llx.Forbidden(
		errors.New("talos: Talos doesn't manage kernel.kexec_load_disabled, and reading it from /proc/sys needs the os:admin role"),
		llx.WithPermissions("os:admin"))
	_, err := bufconnClient(t, &failingDataProvider{err: refused}).GetData(&DataReq{Resource: "talos.kernelParameter"})
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden), "want Forbidden, got %T %v", err, err)
	assert.Equal(t, []string{"os:admin"}, llx.ErrorDetailOf(err).Permissions)
	assert.Equal(t, refused.Error(), err.Error())

	// An unclassified error stays the status it always was, same message.
	_, err = bufconnClient(t, &failingDataProvider{err: errors.New("cannot find user with name 'notthere'")}).GetData(&DataReq{})
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	assert.Equal(t, codes.Unknown, status.Code(err))
	assert.Equal(t, "cannot find user with name 'notthere'", status.Convert(err).Message())
}

func TestGRPCDataCallsForwardCancellation(t *testing.T) {
	for _, operation := range []string{"read", "write"} {
		t.Run(operation, func(t *testing.T) {
			provider := &blockingContextProvider{entered: make(chan struct{}), exited: make(chan struct{})}
			client := bufconnClient(t, provider)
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
