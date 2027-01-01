// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"crypto/tls"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/connection"
	"go.mondoo.com/mql/providers/network/resources/tlsshake/starttls"
	"go.mondoo.com/mql/utils/syncx"
)

// fakeSmtpServer accepts one connection, writes greeting, and answers each
// command line from replies (keyed by the command verb). It records the lines
// the client sent.
func fakeSmtpServer(t *testing.T, greeting string, replies map[string]string) (string, <-chan []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })

	sent := make(chan []string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			sent <- nil
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		var lines []string
		defer func() { sent <- lines }()
		if _, err := conn.Write([]byte(greeting)); err != nil {
			return
		}
		r := bufio.NewReader(conn)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			lines = append(lines, line)
			verb, _, _ := strings.Cut(line, " ")
			reply, ok := replies[strings.ToUpper(verb)]
			if !ok {
				reply = "500 5.5.1 unknown command\r\n"
			}
			if _, err := conn.Write([]byte(reply)); err != nil {
				return
			}
			if strings.EqualFold(verb, "QUIT") {
				return
			}
		}
	}()
	return ln.Addr().String(), sent
}

func TestReadSmtpSession(t *testing.T) {
	// Synthetic: a Postfix-style server offering STARTTLS and AUTH before TLS,
	// with a two-line greeting and the pre-standard AUTH= line next to AUTH.
	addr, sent := fakeSmtpServer(t,
		"220-mx.example.com ESMTP Postfix\r\n220 no UCE\r\n",
		map[string]string{
			"EHLO": "250-mx.example.com\r\n250-PIPELINING\r\n250-SIZE 52428800\r\n250-STARTTLS\r\n" +
				"250-AUTH PLAIN LOGIN\r\n250-AUTH=LOGIN\r\n250-8bitmime\r\n250 SMTPUTF8\r\n",
			"QUIT": "221 2.0.0 Bye\r\n",
		})

	session, err := readSmtpSession("tcp", addr, time.Second)
	require.NoError(t, err)
	assert.Equal(t, "mx.example.com ESMTP Postfix\nno UCE", session.banner)
	assert.True(t, session.ehloAccepted)
	assert.Equal(t, map[string]string{
		"PIPELINING": "",
		"SIZE":       "52428800",
		"STARTTLS":   "",
		"AUTH":       "PLAIN LOGIN LOGIN",
		"8BITMIME":   "",
		"SMTPUTF8":   "",
	}, session.extensions)
	assert.Equal(t, []string{"LOGIN", "PLAIN"}, authMechanisms(session.extensions))

	// the client sent EHLO with its address literal, then QUIT, and nothing else
	assert.Equal(t, []string{"EHLO [127.0.0.1]", "QUIT"}, <-sent)
}

func TestReadSmtpSessionEhloRejected(t *testing.T) {
	// Synthetic: a server without ESMTP support rejects EHLO and advertises no extensions.
	addr, _ := fakeSmtpServer(t, "220 legacy.example.com\r\n", map[string]string{
		"EHLO": "502 5.5.2 command not recognized\r\n",
		"QUIT": "221 bye\r\n",
	})

	session, err := readSmtpSession("tcp", addr, time.Second)
	require.NoError(t, err)
	assert.Equal(t, "legacy.example.com", session.banner)
	assert.False(t, session.ehloAccepted)
	assert.Empty(t, session.extensions)
	assert.Nil(t, authMechanisms(session.extensions))
}

func TestReadSmtpSessionNotReady(t *testing.T) {
	tests := []struct {
		name     string
		greeting string
		want     error
	}{
		// Synthetic: a server refusing this client on connect.
		{"refused on connect", "554 5.7.1 no service for you\r\n", llx.ErrTargetUnavailable},
		// Synthetic: a web server on the port answers nothing like SMTP.
		{"not smtp", "HTTP/1.1 400 Bad Request\r\n\r\n", llx.ErrMalformedData},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			addr, _ := fakeSmtpServer(t, tt.greeting, nil)
			_, err := readSmtpSession("tcp", addr, time.Second)
			require.Error(t, err)
			assert.True(t, errors.Is(err, tt.want), "got %v", err)
		})
	}
}

// A server at its connection limit ends the session with 421, in its greeting or
// after EHLO. The session is read on the next attempt; a 421 after EHLO does not
// read as a server without extensions. The greeting is measured: Exim 4.97,
// default smtp_accept_max, 2026-12-27. The reply to EHLO is synthetic.
func TestReadSmtpSessionRetriesATemporaryRefusal(t *testing.T) {
	delays := starttls.RetryDelays
	starttls.RetryDelays = []time.Duration{time.Millisecond}
	t.Cleanup(func() { starttls.RetryDelays = delays })

	for name, refusal := range map[string][]string{
		"greeting": {"421 Too many concurrent SMTP connections; please try again later.\r\n"},
		"ehlo":     {"220 mx ESMTP\r\n", "421 4.3.2 closing\r\n"},
	} {
		// refusals is how many sessions the server refuses before it serves one.
		for refusals, wantErr := range map[int]bool{1: false, 2: true} {
			t.Run(name+strconv.Itoa(refusals), func(t *testing.T) {
				ln, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				t.Cleanup(func() { ln.Close() })
				go func() {
					for i := 0; ; i++ {
						conn, err := ln.Accept()
						if err != nil {
							return
						}
						replies := refusal
						if i >= refusals {
							replies = []string{"220 mx ESMTP\r\n", "250-mx\r\n250 STARTTLS\r\n", "221 bye\r\n"}
						}
						r := bufio.NewReader(conn)
						for j, reply := range replies {
							if j > 0 {
								_, _ = r.ReadString('\n')
							}
							_, _ = conn.Write([]byte(reply))
						}
						conn.Close()
					}
				}()
				session, err := readSmtpSession("tcp", ln.Addr().String(), time.Second)
				if wantErr {
					require.ErrorIs(t, err, llx.ErrTargetUnavailable)
					return
				}
				require.NoError(t, err)
				assert.Contains(t, session.extensions, "STARTTLS")
			})
		}
	}
}

func TestReadSmtpSessionNoListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	ln.Close()

	_, err = readSmtpSession("tcp", addr, time.Second)
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrTargetUnavailable), "got %v", err)
}

func TestParseEhloExtensions(t *testing.T) {
	tests := []struct {
		name  string
		reply string
		want  map[string]string
	}{
		// Measured: gmail-smtp-in.l.google.com:25, EHLO reply read with nc,
		// 2026-12-20; the client address in the first line is replaced.
		{
			"gmail mx",
			"mx.google.com at your service, [192.0.2.1]\nSIZE 157286400\n8BITMIME\nSTARTTLS\n" +
				"ENHANCEDSTATUSCODES\nPIPELINING\nCHUNKING\nSMTPUTF8\nLIMITS MAILMAX=1000 RCPTMAX=100 RCPTDOMAINMAX=1",
			map[string]string{
				"SIZE": "157286400", "8BITMIME": "", "STARTTLS": "", "ENHANCEDSTATUSCODES": "",
				"PIPELINING": "", "CHUNKING": "", "SMTPUTF8": "", "LIMITS": "MAILMAX=1000 RCPTMAX=100 RCPTDOMAINMAX=1",
			},
		},
		// Synthetic: only the greeting line, no extensions.
		{"greeting only", "mx.example.com Hello", map[string]string{}},
		// Synthetic: keywords are case-insensitive and parameters keep their spacing trimmed.
		{"case and spacing", "mx\nstarttls\n  size   1000  ", map[string]string{"STARTTLS": "", "SIZE": "1000"}},
		// Synthetic: AUTH= alone, without a standard AUTH line.
		{"legacy auth only", "mx\nAUTH=LOGIN PLAIN", map[string]string{"AUTH": "LOGIN PLAIN"}},
		// Synthetic: an empty line inside the reply is skipped.
		{"blank line", "mx\n\nPIPELINING", map[string]string{"PIPELINING": ""}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, parseEhloExtensions(tt.reply))
		})
	}
}

func TestAuthMechanisms(t *testing.T) {
	// Synthetic: mixed case and repeats collapse to one sorted entry each.
	assert.Equal(t, []string{"CRAM-MD5", "LOGIN", "PLAIN"},
		authMechanisms(map[string]string{"AUTH": "plain LOGIN cram-md5 PLAIN"}))
	// Synthetic: AUTH advertised with no mechanisms.
	assert.Equal(t, []string{}, authMechanisms(map[string]string{"AUTH": ""}))
	// Synthetic: no AUTH extension at all.
	assert.Nil(t, authMechanisms(map[string]string{"STARTTLS": ""}))
}

// bufferedConn hands the TLS server any bytes the line reader already took.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// startTLSServer accepts any number of connections and speaks SMTP up to
// STARTTLS, then completes a TLS handshake with cert. offerStartTLS false
// leaves STARTTLS out of the EHLO reply. It counts STARTTLS commands.
func startTLSServer(t *testing.T, cert tls.Certificate, offerStartTLS bool) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })
	conf := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}

	var startTLS atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := conn.Write([]byte("220 mx.test ESMTP\r\n")); err != nil {
					return
				}
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					verb, _, _ := strings.Cut(strings.TrimSpace(line), " ")
					switch strings.ToUpper(verb) {
					case "EHLO":
						reply := "250-mx.test\r\n250 PIPELINING\r\n"
						if offerStartTLS {
							reply = "250-mx.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n"
						}
						_, _ = conn.Write([]byte(reply))
					case "STARTTLS":
						startTLS.Add(1)
						_, _ = conn.Write([]byte("220 2.0.0 ready to start TLS\r\n"))
						_ = tls.Server(bufferedConn{conn, r}, conf).Handshake()
						return
					case "QUIT":
						_, _ = conn.Write([]byte("221 bye\r\n"))
						return
					default:
						_, _ = conn.Write([]byte("502 unknown\r\n"))
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), &startTLS
}

// smtpUpgrade is the SMTP exchange the tls resource runs before a handshake.
func smtpUpgrade(t *testing.T) func(net.Conn) error {
	t.Helper()
	fn, err := starttls.Upgrade(starttls.SMTP)
	require.NoError(t, err)
	return fn
}

func TestSmtpStartTLS(t *testing.T) {
	// Synthetic: a server offering STARTTLS; Go's TLS client completes the
	// handshake on the upgraded connection and receives the certificate.
	addr, _ := startTLSServer(t, tlsCert(t, "mx.test", 7), true)
	conn, err := dialTLSClient("tcp", addr, &tls.Config{InsecureSkipVerify: true}, smtpUpgrade(t))
	require.NoError(t, err)
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	require.Len(t, certs, 1)
	assert.Equal(t, "mx.test", certs[0].Subject.CommonName)

	// Synthetic: a server that does not offer STARTTLS is not asked for it.
	addr, starts := startTLSServer(t, tlsCert(t, "mx.test", 8), false)
	_, err = dialTLSClient("tcp", addr, &tls.Config{InsecureSkipVerify: true}, smtpUpgrade(t))
	require.ErrorIs(t, err, starttls.ErrNotOffered)
	assert.Zero(t, starts.Load())
}

func TestSmtpTls(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = connection.NewHostConnection(1, &inventory.Asset{}, &inventory.Config{Host: "127.0.0.1"})
	smtpAt := func(addr string) *mqlSmtp {
		r, err := NewResource(runtime, "smtp", map[string]*llx.RawData{"target": llx.StringData(addr)})
		require.NoError(t, err)
		return r.(*mqlSmtp)
	}

	// Synthetic: a TLS 1.2 and 1.3 server behind STARTTLS. Every probe of the
	// handshake tester goes through STARTTLS, so it finds the versions; without
	// the upgrade it would find none.
	addr, starts := startTLSServer(t, tlsCert(t, "mx.test", 9), true)
	s := smtpAt(addr)
	conn, err := s.tls()
	require.NoError(t, err)
	require.NotNil(t, conn)
	assert.Equal(t, "smtp", conn.StartTls.Data)
	assert.Contains(t, conn.__id, "+starttls=smtp")

	params, err := conn.params(conn.Socket.Data, conn.DomainName.Data)
	require.NoError(t, err)
	versions, err := conn.versions(params)
	require.NoError(t, err)
	assert.ElementsMatch(t, []any{"tls1.2", "tls1.3"}, versions)

	_, err = conn.certificates(conn.Socket.Data, conn.DomainName.Data)
	require.NoError(t, err)
	require.Len(t, conn.Certificates.Data, 1)
	assert.Greater(t, starts.Load(), int64(5))

	// Synthetic: no STARTTLS offered, so there is no TLS connection to inspect.
	addr, _ = startTLSServer(t, tlsCert(t, "mx.test", 10), false)
	s = smtpAt(addr)
	conn, err = s.tls()
	require.NoError(t, err)
	assert.Nil(t, conn)
	assert.True(t, s.Tls.IsNull())
}
