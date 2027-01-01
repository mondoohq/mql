// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/resources/tlsshake/starttls"
	"go.mondoo.com/mql/providers/network/resources/tlsshake/starttls/starttlstest"
)

// A tls created with a socket, as the k8s provider does, gets an empty
// startTls rather than an unset field; one created by smtp.tls keeps its own.
func TestInitTlsSetsStartTls(t *testing.T) {
	args, _, err := initTls(nil, map[string]*llx.RawData{"socket": llx.StringData("placeholder")})
	require.NoError(t, err)
	require.Contains(t, args, "startTls")
	assert.Equal(t, "", args["startTls"].Value)

	args, _, err = initTls(nil, map[string]*llx.RawData{
		"socket":   llx.StringData("placeholder"),
		"startTls": llx.StringData("smtp"),
	})
	require.NoError(t, err)
	assert.Equal(t, "smtp", args["startTls"].Value)

	// Synthetic: a query names the protocol of a mail or directory port.
	for _, protocol := range []string{"imap", "pop3", "ldap", "ftp", "xmpp", "xmpp-server", "postgres"} {
		args, _, err = initTls(nil, map[string]*llx.RawData{
			"socket":   llx.StringData("placeholder"),
			"startTls": llx.StringData(protocol),
		})
		require.NoError(t, err)
		assert.Equal(t, protocol, args["startTls"].Value)
	}

	// Synthetic: a protocol without an upgrade is refused before any dial.
	_, _, err = initTls(nil, map[string]*llx.RawData{
		"socket":   llx.StringData("placeholder"),
		"startTls": llx.StringData("mysql"),
	})
	require.ErrorContains(t, err, "startTls must be one of: smtp, imap, pop3, ldap, ftp, xmpp, xmpp-server, postgres")
}

func testSocket(address string, port int) *mqlSocket {
	s := &mqlSocket{
		Protocol: plugin.TValue[string]{Data: "tcp", State: plugin.StateIsSet},
		Port:     plugin.TValue[int64]{Data: int64(port), State: plugin.StateIsSet},
		Address:  plugin.TValue[string]{Data: address, State: plugin.StateIsSet},
	}
	s.__id = "tcp://" + address + ":" + strconv.Itoa(port)
	return s
}

// testTls builds a tls resource on a socket the way initTls leaves it.
func testTls(socket *mqlSocket, startTls string) *mqlTls {
	return &mqlTls{
		MqlRuntime: &plugin.Runtime{},
		Socket:     plugin.TValue[*mqlSocket]{Data: socket, State: plugin.StateIsSet},
		DomainName: plugin.TValue[string]{Data: "", State: plugin.StateIsSet},
		StartTls:   plugin.TValue[string]{Data: startTls, State: plugin.StateIsSet},
	}
}

// The Go handshake behind negotiatedGroup and the certificate collection both
// run after the upgrade, for each protocol. Server lines: Measured, Dovecot
// 2.4.2, OpenLDAP 2.6.10, vsftpd 3.0.5 and PostgreSQL 17.12 (see starttlstest).
func TestTls_NegotiatedGroupAndCertificatesBehindStartTLS(t *testing.T) {
	cases := []struct {
		protocol string
		script   starttlstest.Script
	}{
		{starttls.IMAP, starttlstest.DovecotIMAP},
		{starttls.POP3, starttlstest.DovecotPOP3},
		{starttls.LDAP, starttlstest.OpenLDAP},
		{starttls.FTP, starttlstest.VsftpdFTP},
		{starttls.Postgres, starttlstest.PostgreSQL},
	}
	for _, tc := range cases {
		t.Run(tc.protocol, func(t *testing.T) {
			conf := &tls.Config{Certificates: []tls.Certificate{starttlstest.Certificate(t, "mail.lab.test")}}
			srv := starttlstest.New(t, tc.script, conf)
			upgrade, err := starttls.Upgrade(tc.protocol)
			require.NoError(t, err)

			certs, _, nonSniErr, err := gatherTlsCertificates("tcp", "127.0.0.1", strconv.Itoa(srv.Port()), "mail.lab.test", upgrade)
			require.NoError(t, err)
			require.NoError(t, nonSniErr)
			require.Len(t, certs, 1)
			assert.Equal(t, "mail.lab.test", certs[0].Subject.CommonName)

			socket := testSocket("127.0.0.1", srv.Port())
			res := testTls(socket, tc.protocol)
			group, err := res.negotiatedGroup(socket, "mail.lab.test")
			require.NoError(t, err)
			assert.Equal(t, "X25519MLKEM768", group)
		})
	}
}

// An XMPP stream is opened for the domain name of the resource, which is what
// the server answers for: the fake Prosody only goes on when the stream
// header names xmpp.lab.test. Server lines: Measured, Prosody 13.0.1.
func TestTls_XMPPOpensTheStreamForTheDomainName(t *testing.T) {
	cases := []struct {
		protocol string
		script   starttlstest.Script
	}{
		{starttls.XMPP, starttlstest.ProsodyXMPP},
		{starttls.XMPPServer, starttlstest.ProsodyXMPPServer},
	}
	for _, tc := range cases {
		t.Run(tc.protocol, func(t *testing.T) {
			conf := &tls.Config{Certificates: []tls.Certificate{starttlstest.Certificate(t, "xmpp.lab.test")}}
			srv := starttlstest.New(t, tc.script, conf)
			socket := testSocket("127.0.0.1", srv.Port())
			res := testTls(socket, tc.protocol)
			res.DomainName.Data = "xmpp.lab.test"

			group, err := res.negotiatedGroup(socket, "xmpp.lab.test")
			require.NoError(t, err)
			assert.Equal(t, "X25519MLKEM768", group)
		})
	}
}

// The name an upgrade addresses the server by: the domain name, else the
// socket's host unless that is an IP address.
func TestTls_UpgradeServerName(t *testing.T) {
	res := testTls(testSocket("192.0.2.10", 5222), starttls.XMPP)
	assert.Equal(t, "", res.upgradeServerName())

	res = testTls(testSocket("xmpp.example.com", 5222), starttls.XMPP)
	assert.Equal(t, "xmpp.example.com", res.upgradeServerName())

	res.DomainName.Data = "example.com"
	assert.Equal(t, "example.com", res.upgradeServerName())
}

// Synthetic: an endpoint that speaks TLS from the first byte gets a
// ClientHello and no cleartext command.
func TestTls_NoUpgradeWithoutStartTls(t *testing.T) {
	srv := starttlstest.New(t, starttlstest.Script{{"never sent\r\n", ""}}, nil)
	socket := testSocket("127.0.0.1", srv.Port())
	_, _ = testTls(socket, "").negotiatedGroup(socket, "")
	assert.NotContains(t, srv.Received(), "CAPA")
	assert.NotContains(t, srv.Received(), "STARTTLS")
}

func TestAcceptedGroups(t *testing.T) {
	t.Run("accepted groups sorted by name", func(t *testing.T) {
		// Measured: the groups of cloudflare.com:443 on 2026-12-03, each
		// accepted group confirmed with openssl s_client 3.5.10 except
		// X25519Kyber768Draft00, which OpenSSL cannot offer.
		params := map[string]any{"groups": map[string]any{
			"x25519":                true,
			"X25519MLKEM768":        true,
			"secp256r1":             true,
			"X25519Kyber768Draft00": true,
			"x448":                  false,
			"SecP256r1MLKEM768":     false,
		}}
		assert.Equal(t,
			[]any{"X25519Kyber768Draft00", "X25519MLKEM768", "secp256r1", "x25519"},
			acceptedGroups(params))
	})

	t.Run("no groups probed", func(t *testing.T) {
		// Synthetic: an endpoint without TLS 1.3 has no groups entry.
		assert.Equal(t, []any{}, acceptedGroups(map[string]any{}))
	})
}

func TestTlsParam(t *testing.T) {
	// Measured: tls-v1-2.badssl.com:1012 on 2026-12-09. Its DHE handshake
	// sent a 1024-bit prime signed with rsa_pkcs1_sha512 (openssl s_client
	// 4.1.1 -tls1_2 -cipher DHE-RSA-AES256-SHA showed the same), and of the
	// probed curves it accepts only secp256r1.
	params := map[string]any{
		"dhParameterBits":      int64(1024),
		"tls12SignatureScheme": "rsa_pkcs1_sha512",
		"tls12Groups":          map[string]any{"secp256r1": true, "x25519": false},
	}
	bits, ok := tlsParam[int64](params, "dhParameterBits")
	assert.True(t, ok)
	assert.Equal(t, int64(1024), bits)
	scheme, ok := tlsParam[string](params, "tls12SignatureScheme")
	assert.True(t, ok)
	assert.Equal(t, "rsa_pkcs1_sha512", scheme)
	assert.Equal(t, []any{"secp256r1"}, acceptedNames(params, "tls12Groups"))

	// Synthetic: an endpoint without DHE has no dhParameterBits key, and a
	// value of another type is absent too.
	_, ok = tlsParam[int64](map[string]any{}, "dhParameterBits")
	assert.False(t, ok)
	_, ok = tlsParam[int64](map[string]any{"dhParameterBits": "2048"}, "dhParameterBits")
	assert.False(t, ok)
	_, ok = tlsParam[string](nil, "tls12SignatureScheme")
	assert.False(t, ok)
}

// alertServer answers each ClientHello with a fatal TLS alert of the given
// description, as an OpenSSL s_server does when it has no certificate chain it
// may present.
func alertServer(t *testing.T, description byte) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				header := make([]byte, 5)
				if _, err := io.ReadFull(conn, header); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, make([]byte, int(header[3])<<8|int(header[4]))); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, description})
			}()
		}
	}()
	return ln.Addr().String()
}

// handshakeError returns the error Go's TLS client reports for a handshake
// with addr.
func handshakeError(t *testing.T, addr string) error {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if conn != nil {
		_ = conn.Close()
	}
	require.Error(t, err)
	return err
}

func TestExplainRefusedHandshake(t *testing.T) {
	// Measured: an OpenSSL 3.5.10 s_server (Alpine 3.22) with a self-signed
	// ML-DSA-65 certificate, 2026-12-03, logged "no suitable signature
	// algorithm" and sent Go's TLS client a handshake_failure alert (40)
	// after completing TLS 1.3 handshakes with the probes.
	handshakeFailure := handshakeError(t, alertServer(t, 40))
	require.EqualError(t, handshakeFailure, "remote error: tls: handshake failure")

	t.Run("handshake failure after TLS 1.3 probes", func(t *testing.T) {
		err := explainRefusedHandshake(handshakeFailure, true)
		assert.ErrorIs(t, err, handshakeFailure)
		assert.Contains(t, err.Error(), "ML-DSA")
		assert.Contains(t, err.Error(), "remote error: tls: handshake failure")
	})

	t.Run("no TLS 1.3 probe completed", func(t *testing.T) {
		// Synthetic: without a completed TLS 1.3 probe nothing points at the
		// certificate signatures; no target showed this.
		assert.Equal(t, handshakeFailure, explainRefusedHandshake(handshakeFailure, false))
	})

	t.Run("another alert", func(t *testing.T) {
		// Synthetic: protocol_version (70) is not about signatures; no
		// target showed this.
		err := handshakeError(t, alertServer(t, 70))
		assert.Equal(t, err, explainRefusedHandshake(err, true))
	})

	t.Run("connection refused", func(t *testing.T) {
		// Synthetic: a dial error is not an alert; no target showed this.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr := ln.Addr().String()
		require.NoError(t, ln.Close())
		dialErr := handshakeError(t, addr)
		assert.Equal(t, dialErr, explainRefusedHandshake(dialErr, true))
	})
}

// Synthetic: every form a tls or smtp target can take.
func TestSplitTarget(t *testing.T) {
	for target, want := range map[string][2]string{
		"example.com":             {"example.com", ""},
		"example.com:8443":        {"example.com", "8443"},
		"tcp://10.0.0.1:443":      {"10.0.0.1", "443"},
		"2001:db8::1":             {"2001:db8::1", ""},
		"[2001:db8::1]":           {"2001:db8::1", ""},
		"tcp://[2001:db8::1]:465": {"2001:db8::1", "465"},
	} {
		address, port, ok := splitTarget(target)
		assert.True(t, ok, target)
		assert.Equal(t, want, [2]string{address, port}, target)
	}
	for _, target := range []string{"", "[2001:db8::1", "[2001:db8::1]443", "[example]:443"} {
		_, _, ok := splitTarget(target)
		assert.False(t, ok, target)
	}
}

// The connection that reads the certificate waits for a server that turns it
// away because it still counts the probes' connections. The reply is
// measured: Exim 4.97, default smtp_accept_max, 2026-12-27. The single
// refusal is synthetic.
func TestDialTCP_RetriesATemporaryRefusal(t *testing.T) {
	delays := starttls.RetryDelays
	starttls.RetryDelays = []time.Duration{time.Millisecond}
	t.Cleanup(func() { starttls.RetryDelays = delays })
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, "421 Too many concurrent SMTP connections; please try again later.\r\n")
		_ = conn.Close()
		conn, err = ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "220 mx ESMTP\r\n")
		r := bufio.NewReader(conn)
		_, _ = r.ReadString('\n')
		_, _ = io.WriteString(conn, "250-mx\r\n250 STARTTLS\r\n")
		_, _ = r.ReadString('\n')
		_, _ = io.WriteString(conn, "220 go ahead\r\n")
	}()
	upgrade, err := starttls.Upgrade(starttls.SMTP)
	require.NoError(t, err)
	conn, err := dialTCP("tcp4", ln.Addr().String(), upgrade)
	require.NoError(t, err)
	_ = conn.Close()
}
