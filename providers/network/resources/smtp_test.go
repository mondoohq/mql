// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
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

func TestEhloName(t *testing.T) {
	assert.Equal(t, "[192.0.2.10]", ehloName(&net.TCPAddr{IP: net.ParseIP("192.0.2.10")}))
	assert.Equal(t, "[IPv6:2001:db8::1]", ehloName(&net.TCPAddr{IP: net.ParseIP("2001:db8::1")}))
	assert.Equal(t, "[127.0.0.1]", ehloName(&net.UnixAddr{Name: "/tmp/x", Net: "unix"}))
}
