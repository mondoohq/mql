// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package awsec2

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/local"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// No EC2 instance was available when these tests were written. Every case
// is Synthetic until the IMDSv1-allowed and IMDSv2-required pairs are
// captured on a real instance.

func TestInterpretIMDSProbe(t *testing.T) {
	tests := []struct {
		name      string
		put, get  int
		want      IMDSProbe
		wantError bool
	}{
		{
			// Synthetic: httpTokens=optional, both requests answer; no target showed this.
			name: "v1 and v2", put: 200, get: 200,
			want: IMDSProbe{Reachable: true, TokenRequired: false, Version: "v1+v2"},
		},
		{
			// Synthetic: httpTokens=required refuses a tokenless GET with 401; no target showed this.
			name: "v2 required", put: 200, get: 401,
			want: IMDSProbe{Reachable: true, TokenRequired: true, Version: "v2"},
		},
		{
			// Synthetic: endpoint disabled or not on EC2, curl prints 000 for both; no target showed this.
			name: "unreachable", put: 0, get: 0,
			want: IMDSProbe{Reachable: false},
		},
		{
			// Synthetic: the token endpoint refuses while a tokenless GET works; no target showed this.
			name: "v1 only", put: 403, get: 200,
			want: IMDSProbe{Reachable: true, TokenRequired: false, Version: "v1"},
		},
		// Synthetic: answers that do not decide the question are errors, never false.
		{name: "both refused", put: 403, get: 403, wantError: true},
		{name: "token without index", put: 200, get: 0, wantError: true},
		{name: "index without token answer", put: 0, get: 200, wantError: true},
		{name: "401 without a token endpoint", put: 404, get: 401, wantError: true},
		{name: "server error", put: 500, get: 500, wantError: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := interpretIMDSProbe(tc.put, tc.get)
			if tc.wantError {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestParseProbeResult(t *testing.T) {
	// Synthetic: curl's documented exit codes and -w '%{http_code}' output.
	tests := []struct {
		name      string
		exit      int
		out       string
		want      int
		wantError string
	}{
		{name: "200", exit: 0, out: "200", want: 200},
		{name: "401", exit: 0, out: "401", want: 401},
		{name: "connection refused", exit: 7, out: "000", want: 0},
		{name: "timeout", exit: 28, out: "000", want: 0},
		{name: "no curl", exit: 127, out: "", wantError: "no curl on target"},
		{name: "other curl failure", exit: 56, out: "000", wantError: "exit status 56"},
		{name: "empty output", exit: 0, out: "", wantError: "unexpected status"},
		{name: "garbage", exit: 0, out: "<html>", wantError: "unexpected status"},
		{name: "000 with exit 0", exit: 0, out: "000", wantError: "unexpected status"},
		{name: "status with timeout exit", exit: 28, out: "200", wantError: "unexpected status"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseProbeResult(tc.exit, tc.out)
			if tc.wantError != "" {
				require.ErrorContains(t, err, tc.wantError)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestIMDSProbeCommandsReadNoBodyAndNoCredentialPath(t *testing.T) {
	// Synthetic: guards what the probe may send.
	for _, cmd := range []string{imdsProbeTokenCmd(), imdsProbeIndexCmd()} {
		assert.Contains(t, cmd, "-o /dev/null")
		assert.Contains(t, cmd, "-w '%{http_code}'")
		assert.Contains(t, cmd, "--max-time 1")
		for _, forbidden := range []string{"iam/", "security-credentials", "identity-credentials", "user-data"} {
			assert.NotContains(t, cmd, forbidden)
		}
	}
	assert.Contains(t, imdsProbeTokenCmd(), "-X PUT")
	assert.Contains(t, imdsProbeTokenCmd(), "X-aws-ec2-metadata-token-ttl-seconds: 1'")
	assert.True(t, strings.HasSuffix(imdsProbeTokenCmd(), "http://169.254.169.254/latest/api/token"))
	assert.NotContains(t, imdsProbeIndexCmd(), "X-aws-ec2-metadata-token")
	assert.True(t, strings.HasSuffix(imdsProbeIndexCmd(), "http://169.254.169.254/latest/meta-data/"))
}

// fakeConn answers RunCommand from a map of command to curl result.
type fakeConn struct {
	shared.Connection
	caps    shared.Capabilities
	results map[string]shared.Command
	ran     []string
}

func (f *fakeConn) Capabilities() shared.Capabilities { return f.caps }

func (f *fakeConn) RunCommand(cmd string) (*shared.Command, error) {
	f.ran = append(f.ran, cmd)
	res, ok := f.results[cmd]
	if !ok {
		return nil, assert.AnError
	}
	res.Stdout = bytes.NewBufferString(res.Command)
	res.Stderr = &bytes.Buffer{}
	return &res, nil
}

// curlResult builds a command result; Command carries curl's stdout.
func curlResult(exit int, out string) shared.Command {
	return shared.Command{Command: out, ExitStatus: exit}
}

func TestProbeIMDS(t *testing.T) {
	linux := &inventory.Platform{Name: "amazonlinux", Family: []string{"linux", "unix", "os"}}

	t.Run("v2 required", func(t *testing.T) {
		// Synthetic: httpTokens=required; no target showed this.
		conn := &fakeConn{caps: shared.Capability_RunCommand, results: map[string]shared.Command{
			imdsProbeTokenCmd(): curlResult(0, "200"),
			imdsProbeIndexCmd(): curlResult(0, "401"),
		}}
		got, err := ProbeIMDS(conn, linux)
		require.NoError(t, err)
		assert.Equal(t, IMDSProbe{Reachable: true, TokenRequired: true, Version: "v2"}, got)
		assert.Equal(t, []string{imdsProbeTokenCmd(), imdsProbeIndexCmd()}, conn.ran)
	})

	t.Run("unreachable", func(t *testing.T) {
		// Synthetic: both requests time out; no target showed this.
		conn := &fakeConn{caps: shared.Capability_RunCommand, results: map[string]shared.Command{
			imdsProbeTokenCmd(): curlResult(28, "000"),
			imdsProbeIndexCmd(): curlResult(28, "000"),
		}}
		got, err := ProbeIMDS(conn, linux)
		require.NoError(t, err)
		assert.False(t, got.Reachable)
		assert.Empty(t, got.Version)
	})

	t.Run("no curl", func(t *testing.T) {
		// Synthetic: curl is not installed; no target showed this.
		conn := &fakeConn{caps: shared.Capability_RunCommand, results: map[string]shared.Command{
			imdsProbeTokenCmd(): curlResult(127, ""),
		}}
		_, err := ProbeIMDS(conn, linux)
		require.ErrorContains(t, err, "no curl on target")
	})

	t.Run("windows", func(t *testing.T) {
		// Synthetic: Windows is not supported.
		conn := &fakeConn{caps: shared.Capability_RunCommand}
		_, err := ProbeIMDS(conn, &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}})
		require.ErrorContains(t, err, "Windows")
		assert.Empty(t, conn.ran)
	})

	t.Run("no command execution", func(t *testing.T) {
		// Synthetic: a connection without RunCommand.
		conn := &fakeConn{caps: shared.Capability_File}
		_, err := ProbeIMDS(conn, linux)
		require.Error(t, err)
		assert.Empty(t, conn.ran)
	})
}

// TestProbeIMDSWithCurl runs the real probe commands with the local curl
// against a server that behaves like IMDS, so the command strings, curl's
// exit codes and its -w output are what the parser sees.
func TestProbeIMDSWithCurl(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the probe does not run on Windows")
	}
	conn := local.NewConnection(1, &inventory.Config{Type: "local"}, &inventory.Asset{})
	if cmd, err := conn.RunCommand("sh -c 'command -v curl'"); err != nil || cmd.ExitStatus != 0 {
		t.Skip("curl is not installed")
	}
	linux := &inventory.Platform{Name: "debian", Family: []string{"linux", "unix", "os"}}

	newIMDS := func(tokenRequired bool) (*httptest.Server, *[]string) {
		var mu sync.Mutex
		var seen []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen = append(seen, r.Method+" "+r.URL.Path+" ttl="+r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds"))
			mu.Unlock()
			switch {
			case r.Method == http.MethodPut && r.URL.Path == "/latest/api/token":
				_, _ = w.Write([]byte("SYNTHETIC-TOKEN"))
			case r.Method == http.MethodGet && r.URL.Path == "/latest/meta-data/":
				if tokenRequired && r.Header.Get("X-aws-ec2-metadata-token") == "" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte("ami-id\niam/\ninstance-id\n"))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		return srv, &seen
	}
	setEndpoint := func(t *testing.T, endpoint string) {
		prev := imdsProbeEndpoint
		imdsProbeEndpoint = endpoint
		t.Cleanup(func() { imdsProbeEndpoint = prev })
	}

	t.Run("v2 required", func(t *testing.T) {
		// Synthetic: httptest server modelled on httpTokens=required.
		srv, seen := newIMDS(true)
		defer srv.Close()
		setEndpoint(t, srv.URL)
		got, err := ProbeIMDS(conn, linux)
		require.NoError(t, err)
		assert.Equal(t, IMDSProbe{Reachable: true, TokenRequired: true, Version: "v2"}, got)
		assert.Equal(t, []string{"PUT /latest/api/token ttl=1", "GET /latest/meta-data/ ttl="}, *seen)
	})

	t.Run("v1 allowed", func(t *testing.T) {
		// Synthetic: httptest server modelled on httpTokens=optional.
		srv, _ := newIMDS(false)
		defer srv.Close()
		setEndpoint(t, srv.URL)
		got, err := ProbeIMDS(conn, linux)
		require.NoError(t, err)
		assert.Equal(t, IMDSProbe{Reachable: true, TokenRequired: false, Version: "v1+v2"}, got)
	})

	t.Run("connection refused", func(t *testing.T) {
		// Synthetic: nothing listens on the endpoint.
		l, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := l.Addr().String()
		require.NoError(t, l.Close())
		setEndpoint(t, "http://"+addr)
		got, err := ProbeIMDS(conn, linux)
		require.NoError(t, err)
		assert.Equal(t, IMDSProbe{Reachable: false}, got)
	})
}
