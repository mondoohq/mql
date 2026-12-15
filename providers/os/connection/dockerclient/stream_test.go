// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package dockerclient_test

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/moby/moby/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/dockerclient"
)

// The stream client never dials the host in its URL: every connection is a
// stream that start opens. Here start opens a TCP connection to a fake daemon,
// standing in for `docker system dial-stdio` on a target.
func TestStreamClientSpeaksTheAPIOverStreams(t *testing.T) {
	srv, paths := fakeDaemon(t, "1.39")
	addr := strings.TrimPrefix(srv.URL, "http://")

	var dials atomic.Int32
	start := func(ctx context.Context) (io.ReadWriteCloser, error) {
		dials.Add(1)
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}

	cl, err := dockerclient.NewNegotiatedStreamClient(context.Background(), start)
	require.NoError(t, err)
	// The daemon below the client's minimum API version is pinned, as for a
	// socket client.
	assert.Equal(t, "1.39", cl.ClientVersion())

	res, err := cl.ContainerList(context.Background(), client.ContainerListOptions{All: true})
	require.NoError(t, err)
	require.Len(t, res.Items, 1)
	assert.Equal(t, []string{"/mqltest"}, res.Items[0].Names)

	// Callers close the client after each call. That must not end the idle
	// stream, or every call would start a new command on the target.
	require.NoError(t, cl.Close())
	_, err = cl.ContainerList(context.Background(), client.ContainerListOptions{All: true})
	require.NoError(t, err)

	assert.Equal(t, []string{"/v1.39/containers/json", "/v1.39/containers/json"}, *paths)
	// The version probe, the pinned client and both listings share one
	// stream: the pinned client is built on the same transport.
	assert.Equal(t, int32(1), dials.Load())
}

func TestStreamClientReportsStartFailure(t *testing.T) {
	// Synthetic: the target refuses to start the relay command.
	start := func(ctx context.Context) (io.ReadWriteCloser, error) {
		return nil, errors.New("ssh: session refused")
	}
	cl, err := dockerclient.NewNegotiatedStreamClient(context.Background(), start)
	require.NoError(t, err, "a failed version probe is reported by the first request")
	_, err = cl.ContainerList(context.Background(), client.ContainerListOptions{All: true})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ssh: session refused")
}

// failedRelay is a relay command that exited at once, the way
// `docker system dial-stdio` does when it cannot open the daemon's socket.
type failedRelay struct {
	stderr string
}

func (f *failedRelay) Read([]byte) (int, error)    { return 0, errors.New("relay exited") }
func (f *failedRelay) Write(p []byte) (int, error) { return len(p), nil }
func (f *failedRelay) Close() error                { return nil }
func (f *failedRelay) Stderr() string              { return f.stderr }

func TestStreamClientKeepsTheRelayError(t *testing.T) {
	// Measured: docker:dind (Alpine, Docker 29.10.2) over SSH, login user
	// outside the docker group, 2026-12-15. The docker client would replace a
	// transport error naming "dial unix" with "Cannot connect to the Docker
	// daemon at http://docker.example.com".
	stderr := "failed to open the raw stream connection: dial unix /var/run/docker.sock: connect: permission denied\n"
	start := func(ctx context.Context) (io.ReadWriteCloser, error) {
		return &failedRelay{stderr: stderr}, nil
	}
	cl, err := dockerclient.NewNegotiatedStreamClient(context.Background(), start)
	require.NoError(t, err)
	_, err = cl.ContainerList(context.Background(), client.ContainerListOptions{All: true})
	require.Error(t, err)
	assert.Equal(t, "Error response from daemon: docker system dial-stdio: failed to open the raw stream connection: dial unix /var/run/docker.sock: connect: permission denied", err.Error())
	assert.False(t, client.IsErrConnectionFailed(err))
}
