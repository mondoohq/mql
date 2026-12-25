// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package starttlstest provides in-process servers that replay the cleartext
// exchange of a mail, directory, file transfer, chat or database server and
// then speak TLS on the same connection. Tests of the upgrade and of the code
// that dials through it use it instead of a real server.
package starttlstest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Step is one turn of the server: it waits for exactly the bytes in Expect
// (nothing when empty, as for a greeting) and then writes Reply.
type Step struct {
	Expect string
	Reply  string
}

// Script is the cleartext exchange of one connection.
type Script []Step

// The exchanges below were recorded on 2026-12-01 from servers installed from
// Ubuntu 26.04 packages (OpenSSL 3.5.5). The client lines are the ones
// package starttls sends; EHLO carries the address literal of a client on
// 127.0.0.1, which is where the tests connect from.
var (
	// Measured: Postfix 3.10.6, smtpd_tls_security_level = may, port 25.
	PostfixSMTP = Script{
		{"", "220 localhost ESMTP Postfix (Ubuntu)\r\n"},
		{"EHLO [127.0.0.1]\r\n", "250-localhost\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-ETRN\r\n" +
			"250-STARTTLS\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250-DSN\r\n250-SMTPUTF8\r\n250 CHUNKING\r\n"},
		{"STARTTLS\r\n", "220 2.0.0 Ready to start TLS\r\n"},
	}

	// Measured: Postfix 3.10.6, smtpd_tls_security_level = none. The reply
	// to EHLO is the one above without the STARTTLS line.
	PostfixSMTPWithoutTLS = Script{
		{"", "220 localhost ESMTP Postfix (Ubuntu)\r\n"},
		{"EHLO [127.0.0.1]\r\n", "250-localhost\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-ETRN\r\n" +
			"250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250-DSN\r\n250-SMTPUTF8\r\n250 CHUNKING\r\n"},
	}

	// Measured: Postfix 3.10.13 from Debian trixie packages, 2026-12-21, read
	// with a plain socket. With smtpd_client_connection_count_limit or
	// smtpd_client_connection_rate_limit exceeded, the greeting of each
	// connection over the limit is this 421. 172.20.0.1 is the client.
	PostfixSMTPTooManyConnections = Script{
		{"", "421 4.7.0 mx.lab.test Error: too many connections from 172.20.0.1\r\n"},
	}

	// Measured: Postfix 3.10.13, smtpd_delay_reject = no and
	// smtpd_client_restrictions = reject. The greeting is the rejection.
	PostfixSMTPClientRejected = Script{
		{"", "554 5.7.1 <unknown[172.20.0.1]>: Client host rejected: Access denied\r\n"},
	}

	// Measured: Dovecot 2.4.2, port 143. The greeting carries the
	// capabilities, so no CAPABILITY command is needed.
	DovecotIMAP = Script{
		{"", "* OK [CAPABILITY IMAP4rev1 LOGIN-REFERRALS ID ENABLE IDLE SASL-IR LITERAL+ STARTTLS LOGINDISABLED] Dovecot ready.\r\n"},
		{"a2 STARTTLS\r\n", "a2 OK Begin TLS negotiation now.\r\n"},
	}

	// Measured: Dovecot 2.4.2, port 110.
	DovecotPOP3 = Script{
		{"", "+OK Dovecot ready.\r\n"},
		{"CAPA\r\n", "+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\nSTLS\r\nSASL\r\n.\r\n"},
		{"STLS\r\n", "+OK Begin TLS negotiation now.\r\n"},
	}

	// Measured: Dovecot 2.4.1 from Debian trixie packages with ssl = no,
	// 2026-12-21, read with a plain socket. The greeting is the one above
	// without STARTTLS. Asked anyway, the server answers
	// "a2 BAD TLS support isn't enabled."
	DovecotIMAPWithoutTLS = Script{
		{"", "* OK [CAPABILITY IMAP4rev1 LOGIN-REFERRALS ID ENABLE IDLE SASL-IR LITERAL+ LOGINDISABLED] Dovecot ready.\r\n"},
	}

	// Measured: Dovecot 2.4.1 with ssl = no. The capability list is the one
	// above without STLS. Asked anyway, the server answers
	// "-ERR TLS support isn't enabled."
	DovecotPOP3WithoutTLS = Script{
		{"", "+OK Dovecot ready.\r\n"},
		{"CAPA\r\n", "+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\nSASL\r\n.\r\n"},
	}

	// Measured: Dovecot 2.4.1 with process_limit = 2 and client_limit = 1 on
	// its login services. Every client is greeted; when a new connection
	// finds the limit reached, Dovecot ends the oldest session that has not
	// logged in with this line and closes it ("Connection queue full" in its
	// log). The line is unsolicited, so where it lands in the exchange
	// depends on timing; here it answers the first command. Serve these with
	// NewClosing.
	DovecotIMAPQueueFull = Script{
		{"", "* OK [CAPABILITY IMAP4rev1 LOGIN-REFERRALS ID ENABLE IDLE SASL-IR LITERAL+ STARTTLS LOGINDISABLED] Dovecot ready.\r\n"},
		{"a2 STARTTLS\r\n", "* BYE Connection queue full\r\n"},
	}
	DovecotPOP3QueueFull = Script{
		{"", "+OK Dovecot ready.\r\n"},
		{"CAPA\r\n", "-ERR Connection queue full\r\n"},
	}

	// Measured: OpenLDAP 2.6.10 with a certificate, port 389. The response
	// is an ExtendedResponse with resultCode 0 (14 bytes).
	OpenLDAP = Script{
		{LDAPStartTLSRequest, "\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00"},
	}

	// Measured: OpenLDAP 2.6.10 without a certificate. resultCode 2 with the
	// diagnostic message "unsupported extended operation" (44 bytes).
	OpenLDAPWithoutTLS = Script{
		{LDAPStartTLSRequest, "\x30\x2a\x02\x01\x01\x78\x25\x0a\x01\x02\x04\x00\x04\x1eunsupported extended operation"},
	}

	// Measured: Samba 4.22.11 Active Directory domain controller from Debian
	// trixie packages, port 389, 2026-12-21, read with a plain socket. Unlike
	// OpenLDAP, the ExtendedResponse with resultCode 0 also carries the
	// responseName [10] with the StartTLS OID (38 bytes).
	SambaAD = Script{
		{LDAPStartTLSRequest, "\x30\x24\x02\x01\x01\x78\x1f\x0a\x01\x00\x04\x00\x04\x00\x8a\x161.3.6.1.4.1.1466.20037"},
	}

	// Measured: Windows Server 2022 Datacenter Active Directory domain
	// controller with a server certificate, port 389, 2026-12-23, read with a
	// plain socket. The same ExtendedResponse as Samba's, but the envelope
	// and the ExtendedResponse write their lengths in the four-octet long
	// form (0x84) while the elements inside use the short form (46 bytes).
	WindowsAD = Script{
		{LDAPStartTLSRequest, "\x30\x84\x00\x00\x00\x28\x02\x01\x01\x78\x84\x00\x00\x00\x1f" +
			"\x0a\x01\x00\x04\x00\x04\x00\x8a\x161.3.6.1.4.1.1466.20037"},
	}

	// Measured: the same domain controller before it had a server
	// certificate. resultCode 52 (unavailable) with a diagnostic message
	// that ends in a NUL byte, and the responseName (131 bytes).
	WindowsADWithoutCertificate = Script{
		{LDAPStartTLSRequest, "\x30\x84\x00\x00\x00\x7d\x02\x01\x01\x78\x84\x00\x00\x00\x74" +
			"\x0a\x01\x34\x04\x00\x04\x55" +
			"00000000: LdapErr: DSID-0C091718, comment: Error initializing SSL/TLS, data 0, v4f7c\x00" +
			"\x8a\x161.3.6.1.4.1.1466.20037"},
	}
)

// The exchanges below were recorded on 2026-12-23 with a plain socket from
// servers installed from Debian trixie packages (OpenSSL 3.5), each in its
// default configuration plus a certificate, and again with TLS switched off.
var (
	// Measured: vsftpd 3.0.5 with ssl_enable=YES, port 21.
	VsftpdFTP = Script{
		{"", "220 (vsFTPd 3.0.5)\r\n"},
		{"AUTH TLS\r\n", "234 Proceed with negotiation.\r\n"},
	}

	// Measured: vsftpd 3.0.5 with ssl_enable=NO. It answers AUTH like any
	// command before a login.
	VsftpdFTPWithoutTLS = Script{
		{"", "220 (vsFTPd 3.0.5)\r\n"},
		{"AUTH TLS\r\n", "530 Please login with USER and PASS.\r\n"},
	}

	// Measured: ProFTPD 1.3.8c with mod_tls and a DisplayConnect file of two
	// lines. The greeting is a multi-line reply whose second line carries no
	// code. 192.168.215.3 is the server's own address.
	ProFTPD = Script{
		{"", "220-Welcome to the lab\r\n Second line of the banner\r\n220 ProFTPD Server (Debian) [::ffff:192.168.215.3]\r\n"},
		{"AUTH TLS\r\n", "234 AUTH TLS successful\r\n"},
	}

	// Measured: ProFTPD 1.3.8c as packaged, mod_tls not loaded.
	ProFTPDWithoutTLS = Script{
		{"", "220 ProFTPD Server (Debian) [::ffff:192.168.215.3]\r\n"},
		{"AUTH TLS\r\n", "500 AUTH not understood\r\n"},
	}

	// Measured: Prosody 13.0.1, client-to-server port 5222, stream opened
	// for the host it serves.
	ProsodyXMPP = Script{
		{XMPPClientHeader, "<?xml version='1.0'?><stream:stream version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='xmpp.lab.test' xml:lang='en' id='3c4a7644-2ba2-4cff-89b9-5eea156270b4'>" +
			"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls><limits xmlns='urn:xmpp:stream-limits:0'><max-bytes>10000</max-bytes><idle-seconds>840</idle-seconds></limits></stream:features>"},
		{XMPPStartTLS, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"},
	}

	// Measured: Prosody 13.0.1, server-to-server port 5269, stream opened
	// without a "from".
	ProsodyXMPPServer = Script{
		{XMPPServerHeader, "<?xml version='1.0'?><stream:stream version='1.0' xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:server' id='93bb64ec-a588-4916-bed4-9d3f3b9057e4' xml:lang='en' xmlns:db='jabber:server:dialback' from='xmpp.lab.test' to=''>" +
			"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls><dialback xmlns='urn:xmpp:features:dialback'/><limits xmlns='urn:xmpp:stream-limits:0'><idle-seconds>840</idle-seconds></limits></stream:features>"},
		{XMPPStartTLS, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"},
	}

	// Measured: Prosody 13.0.1, port 5222, stream opened for the IP address
	// 127.0.0.1, which is not a host it serves. It ends the stream and closes
	// the connection. Serve with NewClosing.
	ProsodyXMPPUnknownHost = Script{
		{XMPPAddressHeader, "<?xml version='1.0'?><stream:stream version='1.0' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' from='127.0.0.1' xml:lang='en' id='6e046c1d-49fa-4930-acb7-540db794876e'>" +
			"<stream:error><host-unknown xmlns='urn:ietf:params:xml:ns:xmpp-streams'/><text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>This server does not serve 127.0.0.1</text></stream:error></stream:stream>"},
	}

	// Measured: Prosody 13.0.1 with its module "tls" disabled, port 5222.
	// With no TLS it has no feature to offer a client, and ends the stream
	// with an error instead of an empty feature list. Serve with NewClosing.
	ProsodyXMPPWithoutTLS = Script{
		{XMPPClientHeader, "<?xml version='1.0'?><stream:stream xml:lang='en' from='xmpp.lab.test' id='086d8746-d63e-4173-8a6a-d824f8edb286' version='1.0' xmlns:stream='http://etherx.jabber.org/streams' xmlns='jabber:client'>" +
			"<stream:error><undefined-condition xmlns='urn:ietf:params:xml:ns:xmpp-streams'/><text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>No stream features to proceed with</text></stream:error></stream:stream>"},
	}

	// Measured: Prosody 13.0.1 with its module "tls" disabled, port 5269.
	// The features list dialback and no starttls. Asked anyway, the server
	// answers with the stream error unsupported-stanza-type.
	ProsodyXMPPServerWithoutTLS = Script{
		{XMPPServerHeader, "<?xml version='1.0'?><stream:stream xml:lang='en' from='xmpp.lab.test' id='4d00bc7b-e1b6-42d0-b7db-5d94bd5457ba' to='' xmlns:stream='http://etherx.jabber.org/streams' version='1.0' xmlns:db='jabber:server:dialback' xmlns='jabber:server'>" +
			"<stream:features><dialback xmlns='urn:xmpp:features:dialback'/><limits xmlns='urn:xmpp:stream-limits:0'><idle-seconds>840</idle-seconds></limits></stream:features>"},
	}

	// Measured: PostgreSQL 17.12 with ssl = on, port 5432.
	PostgreSQL = Script{{PostgresSSLRequest, "S"}}

	// Measured: PostgreSQL 17.12 with ssl = off.
	PostgreSQLWithoutTLS = Script{{PostgresSSLRequest, "N"}}
)

const (
	// XMPPClientHeader is the stream header package starttls sends for a
	// client-to-server stream to xmpp.lab.test, XMPPServerHeader the one for
	// a server-to-server stream, and XMPPAddressHeader the one a client
	// stream gets when no server name is known and the server is 127.0.0.1.
	XMPPClientHeader  = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='xmpp.lab.test' version='1.0'>"
	XMPPServerHeader  = "<?xml version='1.0'?><stream:stream xmlns='jabber:server' xmlns:stream='http://etherx.jabber.org/streams' to='xmpp.lab.test' version='1.0'>"
	XMPPAddressHeader = "<?xml version='1.0'?><stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' to='127.0.0.1' version='1.0'>"
	// XMPPStartTLS is the STARTTLS command of RFC 6120 section 5.4.2.1.
	XMPPStartTLS = "<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"
	// PostgresSSLRequest is the 8-byte SSLRequest: length 8, code 80877103.
	PostgresSSLRequest = "\x00\x00\x00\x08\x04\xd2\x16\x2f"
)

// LDAPStartTLSRequest is the 31-byte StartTLS extended request with message
// id 1, as sent to the servers above.
const LDAPStartTLSRequest = "\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037"

// Server is a running fake.
type Server struct {
	ln     net.Listener
	script Script
	conf   *tls.Config
	// hangup closes the connection when the script ends.
	hangup bool

	// Upgrades counts the connections that completed the whole script.
	Upgrades atomic.Int64
	// Handshakes counts the TLS handshakes the server completed.
	Handshakes atomic.Int64

	mu       sync.Mutex
	received bytes.Buffer
}

// New starts a server that runs script on every connection and then, when conf
// is not nil, serves TLS with it on the same connection. It stops with the test.
func New(t testing.TB, script Script, conf *tls.Config) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ln: ln, script: script, conf: conf}
	t.Cleanup(func() { _ = ln.Close() })
	go s.serve()
	return s
}

// NewClosing starts a server that runs script on every connection and then
// closes it, as a server does that ended the session with its last line.
func NewClosing(t testing.TB, script Script) *Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{ln: ln, script: script, hangup: true}
	t.Cleanup(func() { _ = ln.Close() })
	go s.serve()
	return s
}

// Addr is the host:port the server listens on.
func (s *Server) Addr() string { return s.ln.Addr().String() }

// Port is the port the server listens on.
func (s *Server) Port() int { return s.ln.Addr().(*net.TCPAddr).Port }

// Received returns every cleartext byte clients sent so far.
func (s *Server) Received() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.received.String()
}

func (s *Server) serve() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		go s.handle(conn)
	}
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	for _, step := range s.script {
		if step.Expect != "" {
			got := make([]byte, len(step.Expect))
			n, err := io.ReadFull(conn, got)
			s.mu.Lock()
			s.received.Write(got[:n])
			s.mu.Unlock()
			if err != nil || string(got) != step.Expect {
				return
			}
		}
		if _, err := io.WriteString(conn, step.Reply); err != nil {
			return
		}
	}
	if s.hangup {
		return
	}
	s.Upgrades.Add(1)

	if s.conf == nil {
		// Hold the connection until the client gives up, as a server does
		// that waits for the next command.
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	tc := tls.Server(conn, s.conf)
	if err := tc.Handshake(); err != nil {
		return
	}
	s.Handshakes.Add(1)
	_, _ = io.Copy(io.Discard, tc)
}

// Certificate returns a self-signed ECDSA P-256 server certificate for
// commonName.
func Certificate(t testing.TB, commonName string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     []string{commonName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
