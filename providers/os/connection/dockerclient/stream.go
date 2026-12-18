// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package dockerclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/moby/moby/client"
)

// DialStdioCommand runs on the target to reach its daemon. The docker CLI
// connects to the daemon it would talk to itself (DOCKER_HOST, the active
// context, else the default socket) and relays the Engine API over its
// standard input and output. `docker -H ssh://host` uses the same command.
const DialStdioCommand = "docker system dial-stdio"

// streamHost is the host the client puts in its requests. The dialer ignores
// it: every connection is a new command stream to the target's daemon.
const streamHost = "http://docker.example.com"

// streamIdleTimeout is how long an idle stream stays open for the next
// request before its command is ended.
const streamIdleTimeout = 90 * time.Second

// StartStream starts the command that relays one connection to the daemon.
type StartStream func(ctx context.Context) (io.ReadWriteCloser, error)

// NewNegotiatedStreamClient builds a client that reaches the daemon through
// command streams instead of a socket: each connection the client opens runs
// start once, and the client speaks the Engine API over that stream. Idle
// streams are kept for the next request, also after Close, so one client can
// serve many short calls without a new command per call. Idle streams end
// after streamIdleTimeout.
//
// The API version is negotiated as NewNegotiatedDockerClient describes.
func NewNegotiatedStreamClient(ctx context.Context, start StartStream) (*client.Client, error) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			rwc, err := start(ctx)
			if err != nil {
				return nil, err
			}
			return &streamConn{ReadWriteCloser: rwc}, nil
		},
		IdleConnTimeout:     streamIdleTimeout,
		MaxIdleConnsPerHost: 4,
	}
	return newNegotiatedClient(ctx, []client.Opt{
		client.WithHost(streamHost),
		// Set after WithHost, which needs the default *http.Transport to
		// configure. A RoundTripper that is not an *http.Transport is also
		// what keeps client.Close from ending the idle streams.
		client.WithHTTPClient(&http.Client{Transport: keepIdleTransport{transport}}),
	})
}

// keepIdleTransport hides the transport's CloseIdleConnections, so closing
// one user of a shared client does not end the streams of the others.
//
// It also reports a relay command that failed (RelayError) as the 502 Bad
// Gateway answer a proxy gives when it cannot reach its upstream. The docker
// client replaces a transport error whose text names a refused connection or
// a unix socket with "Cannot connect to the Docker daemon at <host>", which
// would drop what the relay wrote to standard error, such as the permission
// error of a login user outside the docker group. An API error keeps its
// message.
type keepIdleTransport struct {
	rt http.RoundTripper
}

func (t keepIdleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := t.rt.RoundTrip(req)
	var relayErr *RelayError
	if err != nil && errors.As(err, &relayErr) {
		return relayErrorResponse(req, relayErr), nil
	}
	return res, err
}

// relayErrorResponse is the Engine API error answer that carries a failed
// relay's message.
func relayErrorResponse(req *http.Request, relayErr *RelayError) *http.Response {
	body, _ := json.Marshal(map[string]string{"message": relayErr.Error()})
	return &http.Response{
		Status:        http.StatusText(http.StatusBadGateway),
		StatusCode:    http.StatusBadGateway,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

// RelayError is a relay command that ended the stream with an error on its
// standard error, for example `docker system dial-stdio` refused the daemon's
// socket.
type RelayError struct {
	Stderr string
	Err    error
}

func (e *RelayError) Error() string {
	return DialStdioCommand + ": " + e.Stderr
}

func (e *RelayError) Unwrap() error { return e.Err }

// stderrStream is a stream that keeps its command's standard error.
type stderrStream interface {
	Stderr() string
}

// streamConn presents a command stream as the net.Conn the HTTP transport
// dials. A stream has no addresses and no deadlines; request contexts end a
// stuck request by closing the connection.
type streamConn struct {
	io.ReadWriteCloser
}

// Read turns the end of a stream whose command complained on standard error
// into a RelayError.
func (c *streamConn) Read(p []byte) (int, error) {
	n, err := c.ReadWriteCloser.Read(p)
	if err != nil {
		if s, ok := c.ReadWriteCloser.(stderrStream); ok {
			if stderr := strings.TrimSpace(s.Stderr()); stderr != "" {
				return n, &RelayError{Stderr: stderr, Err: err}
			}
		}
	}
	return n, err
}

type streamAddr struct{}

func (streamAddr) Network() string { return "stream" }
func (streamAddr) String() string  { return DialStdioCommand }

func (c *streamConn) LocalAddr() net.Addr                { return streamAddr{} }
func (c *streamConn) RemoteAddr() net.Addr               { return streamAddr{} }
func (c *streamConn) SetDeadline(_ time.Time) error      { return nil }
func (c *streamConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *streamConn) SetWriteDeadline(_ time.Time) error { return nil }
