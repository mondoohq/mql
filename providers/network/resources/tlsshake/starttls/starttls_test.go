// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package starttls_test

import (
	"crypto/tls"
	"io"
	"net"
	"net/textproto"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/network/resources/tlsshake/starttls"
	"go.mondoo.com/mql/providers/network/resources/tlsshake/starttls/starttlstest"
)

func dial(t *testing.T, srv *starttlstest.Server) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	return conn
}

// tlv encodes one BER element. lengthOctets is the number of octets after the
// first length octet: 0 for the short form, 1 to 4 for a long form.
func tlv(tag byte, lengthOctets int, value string) string {
	out := []byte{tag}
	if lengthOctets == 0 {
		if len(value) > 0x7f {
			panic("value needs a long-form length")
		}
		out = append(out, byte(len(value)))
	} else {
		out = append(out, 0x80|byte(lengthOctets))
		for i := lengthOctets - 1; i >= 0; i-- {
			out = append(out, byte(len(value)>>(8*i)))
		}
	}
	return string(out) + value
}

// ldapResponse hand-builds a StartTLS ExtendedResponse for message 1 (RFC
// 4511 section 4.12): the envelope with envelopeOctets length octets, every
// element inside it with elementOctets. No server sent these bytes; they
// exercise the length forms BER allows. responseName is left out when empty.
func ldapResponse(envelopeOctets, elementOctets int, resultCode byte, diagnostic, responseName string) string {
	result := tlv(0x0a, elementOctets, string([]byte{resultCode})) +
		tlv(0x04, elementOctets, "") +
		tlv(0x04, elementOctets, diagnostic)
	if responseName != "" {
		result += tlv(0x8a, elementOctets, responseName)
	}
	return tlv(0x30, envelopeOctets, tlv(0x02, elementOctets, "\x01")+tlv(0x78, elementOctets, result))
}

// The helper writes the lengths this file's cases rely on.
func TestLDAPResponseHelper(t *testing.T) {
	assert.Equal(t, starttlstest.OpenLDAP[0].Reply, ldapResponse(0, 0, 0, "", ""))
	assert.Equal(t, starttlstest.OpenLDAPWithoutTLS[0].Reply, ldapResponse(0, 0, 2, "unsupported extended operation", ""))
	assert.Equal(t, starttlstest.SambaAD[0].Reply, ldapResponse(0, 0, 0, "", "1.3.6.1.4.1.1466.20037"))
	assert.Equal(t, "\x04\x84\x00\x00\x01\x02"+strings.Repeat("x", 258), tlv(0x04, 4, strings.Repeat("x", 258)))
}

func serverConf(t *testing.T, curves ...tls.CurveID) *tls.Config {
	return &tls.Config{
		Certificates:     []tls.Certificate{starttlstest.Certificate(t, "mail.lab.test")},
		CurvePreferences: curves,
	}
}

// After the upgrade the same connection completes a TLS handshake, and the
// group is the one the server allows. The server lines are the measured ones
// (see starttlstest).
func TestNegotiate_UpgradesAndHandsOverToTLS(t *testing.T) {
	cases := []struct {
		name     string
		protocol string
		script   starttlstest.Script
		curves   []tls.CurveID
		group    tls.CurveID
	}{
		// Measured: Postfix 3.10.6 with tls_eecdh_auto_curves including X25519MLKEM768.
		{"postfix smtp, hybrid group", starttls.SMTP, starttlstest.PostfixSMTP, nil, tls.X25519MLKEM768},
		// Measured: Postfix 3.10.6 with its default curves negotiated X25519.
		{"postfix smtp, default curves", starttls.SMTP, starttlstest.PostfixSMTP, []tls.CurveID{tls.X25519}, tls.X25519},
		// Measured: Dovecot 2.4.2 negotiated X25519MLKEM768 on 143 and 110.
		{"dovecot imap", starttls.IMAP, starttlstest.DovecotIMAP, nil, tls.X25519MLKEM768},
		{"dovecot pop3", starttls.POP3, starttlstest.DovecotPOP3, nil, tls.X25519MLKEM768},
		// Measured: OpenLDAP 2.6.10 negotiated X25519MLKEM768 on 389.
		{"openldap", starttls.LDAP, starttlstest.OpenLDAP, nil, tls.X25519MLKEM768},
		// Measured: Samba 4.22.11 AD DC negotiated secp384r1 on 389. Its response
		// has a responseName after the result, which the reader must skip.
		{"samba ad dc", starttls.LDAP, starttlstest.SambaAD, []tls.CurveID{tls.CurveP384}, tls.CurveP384},
		// Measured: Windows Server 2022 AD DC negotiated secp384r1 on 389 with
		// this prober. Its response writes two lengths in the four-octet form.
		{"windows ad dc", starttls.LDAP, starttlstest.WindowsAD, []tls.CurveID{tls.CurveP384}, tls.CurveP384},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := starttlstest.New(t, tc.script, serverConf(t, tc.curves...))
			conn := dial(t, srv)

			require.NoError(t, starttls.Negotiate(conn, tc.protocol))

			client := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
			require.NoError(t, client.Handshake())
			cs := client.ConnectionState()
			assert.Equal(t, tc.group, cs.CurveID)
			assert.Equal(t, "mail.lab.test", cs.PeerCertificates[0].Subject.CommonName)
		})
	}
}

func TestNegotiate_ServerDoesNotOfferTheUpgrade(t *testing.T) {
	cases := []struct {
		name     string
		protocol string
		script   starttlstest.Script
		// notSent must not appear in what the client sent
		notSent string
	}{
		// Measured: Postfix 3.10.6 with smtpd_tls_security_level = none.
		{"postfix without tls", starttls.SMTP, starttlstest.PostfixSMTPWithoutTLS, "STARTTLS"},
		// Measured: OpenLDAP 2.6.10 without a certificate, resultCode 2.
		{"openldap without tls", starttls.LDAP, starttlstest.OpenLDAPWithoutTLS, ""},
		// Measured: Windows Server 2022 AD DC without a server certificate,
		// resultCode 52, lengths in the four-octet form.
		{"windows ad dc without a certificate", starttls.LDAP, starttlstest.WindowsADWithoutCertificate, ""},
		// Hand-built, not captured from a server: refusals with every length in
		// the four-byte long form. resultCode 52 is unavailable, 2 protocolError.
		{"ldap unavailable with four-byte lengths", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, ldapResponse(4, 4, 52, "TLS is not available", "")},
		}, ""},
		{"ldap protocolError with four-byte lengths", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, ldapResponse(4, 4, 2, "", "1.3.6.1.4.1.1466.20037")},
		}, ""},
		{"ldap unavailable with a long envelope and short elements", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, ldapResponse(4, 0, 52, "", "")},
		}, ""},
		// Synthetic: a server that lists STARTTLS and then refuses it; no target showed this.
		{"smtp 454 on the command", starttls.SMTP, starttlstest.Script{
			{"", "220 mail ESMTP\r\n"},
			{"EHLO [127.0.0.1]\r\n", "250-mail\r\n250 STARTTLS\r\n"},
			{"STARTTLS\r\n", "454 4.7.0 TLS not available due to temporary reason\r\n"},
		}, ""},
		// Measured: Dovecot 2.4.1 with ssl = no, its greeting without STARTTLS.
		{"dovecot imap without tls", starttls.IMAP, starttlstest.DovecotIMAPWithoutTLS, "STARTTLS"},
		// Synthetic: IMAP that refuses the command; no target showed this.
		{"imap BAD", starttls.IMAP, starttlstest.Script{
			{"", "* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n"},
			{"a2 STARTTLS\r\n", "a2 BAD TLS is not configured\r\n"},
		}, ""},
		// Synthetic: IMAP session that is already authenticated; no target showed this.
		{"imap PREAUTH", starttls.IMAP, starttlstest.Script{{"", "* PREAUTH ready\r\n"}}, "STARTTLS"},
		// Measured: Dovecot 2.4.1 with ssl = no, its capability list without STLS.
		{"dovecot pop3 without tls", starttls.POP3, starttlstest.DovecotPOP3WithoutTLS, "STLS"},
		// Synthetic: POP3 that refuses the command; no target showed this.
		{"pop3 -ERR", starttls.POP3, starttlstest.Script{
			{"", "+OK ready\r\n"},
			{"CAPA\r\n", "+OK\r\nSTLS\r\n.\r\n"},
			{"STLS\r\n", "-ERR TLS is not configured\r\n"},
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := starttlstest.New(t, tc.script, nil)
			err := starttls.Negotiate(dial(t, srv), tc.protocol)
			require.ErrorIs(t, err, starttls.ErrNotOffered)
			if tc.notSent != "" {
				assert.NotContains(t, srv.Received(), tc.notSent)
			}
		})
	}
}

// A server that turns the session away says nothing about TLS. The error
// carries its reply and is not ErrNotOffered: a mail server that limits
// connections answers some probes of a scan with 421 while it offers STARTTLS
// to the others.
func TestNegotiate_ServerRefusesTheSession(t *testing.T) {
	cases := []struct {
		name   string
		script starttlstest.Script
		reply  string
		// notSent must not appear in what the client sent
		notSent string
	}{
		// Measured: Postfix 3.10.13 over its connection count or rate limit.
		{
			"postfix over its connection limit", starttlstest.PostfixSMTPTooManyConnections,
			"421 4.7.0 mx.lab.test Error: too many connections from 172.20.0.1", "EHLO",
		},
		// Measured: Postfix 3.10.13 that rejects the client in its greeting.
		{
			"postfix rejects the client", starttlstest.PostfixSMTPClientRejected,
			"554 5.7.1 <unknown[172.20.0.1]>: Client host rejected: Access denied", "EHLO",
		},
		// Synthetic: a server that greets and then refuses EHLO; no target showed this.
		{"ehlo refused", starttlstest.Script{
			{"", "220 mail ESMTP\r\n"},
			{"EHLO [127.0.0.1]\r\n", "550 5.7.1 access denied\r\n"},
		}, "550 5.7.1 access denied", "STARTTLS"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := starttlstest.New(t, tc.script, nil)
			err := starttls.Negotiate(dial(t, srv), starttls.SMTP)
			require.ErrorIs(t, err, starttls.ErrRefused)
			assert.Equal(t, tc.reply[0] == '4', starttls.IsTemporary(err), "only a 4xx reply is temporary")
			assert.NotErrorIs(t, err, starttls.ErrNotOffered)
			assert.ErrorContains(t, err, tc.reply)
			assert.NotContains(t, srv.Received(), tc.notSent)
		})
	}
}

// Dovecot ends a session that waits for its login when a new connection finds
// the login processes full. The error is the refusal with Dovecot's line, not
// "does not offer the upgrade": the same server lists STARTTLS and STLS.
func TestNegotiate_ServerEndsTheSession(t *testing.T) {
	cases := []struct {
		name     string
		protocol string
		script   starttlstest.Script
		reply    string
	}{
		// Measured: Dovecot 2.4.1 with its login services at their limit.
		{"dovecot imap queue full", starttls.IMAP, starttlstest.DovecotIMAPQueueFull, "* BYE Connection queue full"},
		{"dovecot pop3 queue full", starttls.POP3, starttlstest.DovecotPOP3QueueFull, "-ERR Connection queue full"},
		// Synthetic: a server that refuses the client in its greeting; no target showed this.
		{"imap BYE greeting", starttls.IMAP, starttlstest.Script{{"", "* BYE too many connections\r\n"}}, "* BYE too many connections"},
		{"pop3 -ERR greeting", starttls.POP3, starttlstest.Script{{"", "-ERR too many connections\r\n"}}, "-ERR too many connections"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := starttlstest.NewClosing(t, tc.script)
			err := starttls.Negotiate(dial(t, srv), tc.protocol)
			require.ErrorIs(t, err, starttls.ErrRefused)
			assert.NotErrorIs(t, err, starttls.ErrNotOffered)
			assert.ErrorContains(t, err, tc.reply)
		})
	}
}

// Synthetic: a POP3 server without CAPA that then stays silent is a timeout,
// not a refusal; no target showed this.
func TestNegotiate_POP3WithoutCAPAThatStaysSilent(t *testing.T) {
	srv := starttlstest.New(t, starttlstest.Script{
		{"", "+OK ready\r\n"},
		{"CAPA\r\n", "-ERR unknown command\r\n"},
	}, nil)
	conn := dial(t, srv)
	require.NoError(t, conn.SetDeadline(time.Now().Add(200*time.Millisecond)))
	err := starttls.Negotiate(conn, starttls.POP3)
	require.Error(t, err)
	assert.NotErrorIs(t, err, starttls.ErrRefused)
	assert.NotErrorIs(t, err, starttls.ErrNotOffered)
}

// Synthetic: a refused STARTTLS command keeps the server's reason; no target
// showed this.
func TestNegotiate_RefusedCommandKeepsTheReply(t *testing.T) {
	srv := starttlstest.New(t, starttlstest.Script{
		{"", "220 mail ESMTP\r\n"},
		{"EHLO [127.0.0.1]\r\n", "250-mail\r\n250 STARTTLS\r\n"},
		{"STARTTLS\r\n", "454 4.7.0 TLS not available due to temporary reason\r\n"},
	}, nil)
	err := starttls.Negotiate(dial(t, srv), starttls.SMTP)
	require.ErrorIs(t, err, starttls.ErrNotOffered)
	assert.ErrorContains(t, err, "454 4.7.0 TLS not available due to temporary reason")
}

// Synthetic: shapes the protocols allow that the measured servers did not use.
func TestNegotiate_AcceptsOtherValidReplies(t *testing.T) {
	cases := []struct {
		name     string
		protocol string
		script   starttlstest.Script
	}{
		{"smtp greeting over several lines", starttls.SMTP, starttlstest.Script{
			{"", "220-mail ESMTP\r\n220-second line\r\n220 ready\r\n"},
			{"EHLO [127.0.0.1]\r\n", "250-mail\r\n250 starttls\r\n"},
			{"STARTTLS\r\n", "220 go ahead\r\n"},
		}},
		{"imap capabilities only on request", starttls.IMAP, starttlstest.Script{
			{"", "* OK ready\r\n"},
			{"a1 CAPABILITY\r\n", "* CAPABILITY IMAP4rev1 STARTTLS\r\na1 OK done\r\n"},
			{"a2 STARTTLS\r\n", "a2 OK begin\r\n"},
		}},
		{"pop3 without CAPA", starttls.POP3, starttlstest.Script{
			{"", "+OK ready\r\n"},
			{"CAPA\r\n", "-ERR unknown command\r\n"},
			{"STLS\r\n", "+OK begin\r\n"},
		}},
		{"ldap response with a two-byte length", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x82\x00\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00"},
		}},
		// Hand-built, not captured from a server: the OpenLDAP response with
		// every length in the four-byte long form (0x84), 38 bytes.
		{"ldap response with four-byte lengths", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x84\x00\x00\x00\x20" +
				"\x02\x84\x00\x00\x00\x01\x01" +
				"\x78\x84\x00\x00\x00\x13" +
				"\x0a\x84\x00\x00\x00\x01\x00" +
				"\x04\x84\x00\x00\x00\x00" +
				"\x04\x84\x00\x00\x00\x00"},
		}},
		{"ldap response with four-byte lengths and a response name", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, ldapResponse(4, 4, 0, "", "1.3.6.1.4.1.1466.20037")},
		}},
		{"ldap response with a long envelope and short elements", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, ldapResponse(4, 0, 0, "", "")},
		}},
		{"ldap response with a short envelope and long elements", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, ldapResponse(0, 3, 0, "", "")},
		}},
		{"ldap response with one-byte long-form lengths", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, ldapResponse(1, 1, 0, "", "")},
		}},
		// 4096 bytes of content is the bound of the reader.
		{"ldap response at the size bound", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, ldapResponse(4, 4, 0, strings.Repeat("x", 4096-32), "")},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := starttlstest.New(t, tc.script, serverConf(t))
			conn := dial(t, srv)
			require.NoError(t, starttls.Negotiate(conn, tc.protocol))
			require.NoError(t, tls.Client(conn, &tls.Config{InsecureSkipVerify: true}).Handshake())
		})
	}
}

// Synthetic: replies that are not valid for the protocol or exceed the bounds
// of the reader. None of them may start a handshake.
func TestNegotiate_RejectsMalformedReplies(t *testing.T) {
	cases := []struct {
		name     string
		protocol string
		script   starttlstest.Script
	}{
		{"cleartext after the smtp go-ahead", starttls.SMTP, starttlstest.Script{
			{"", "220 mail ESMTP\r\n"},
			{"EHLO [127.0.0.1]\r\n", "250-mail\r\n250 STARTTLS\r\n"},
			{"STARTTLS\r\n", "220 go ahead\r\n250 injected\r\n"},
		}},
		{"cleartext after the imap go-ahead", starttls.IMAP, starttlstest.Script{
			{"", "* OK [CAPABILITY IMAP4rev1 STARTTLS] ready\r\n"},
			{"a2 STARTTLS\r\n", "a2 OK begin\r\n* injected\r\n"},
		}},
		{"smtp line longer than the bound", starttls.SMTP, starttlstest.Script{
			{"", "220 " + strings.Repeat("x", 5000) + "\r\n"},
		}},
		{"smtp reply longer than the bound", starttls.SMTP, starttlstest.Script{
			{"", strings.Repeat("220-line\r\n", 100) + "220 ready\r\n"},
		}},
		{"smtp greeting that is not smtp", starttls.SMTP, starttlstest.Script{{"", "SSH-2.0-OpenSSH_10.0\r\n"}}},
		{"imap greeting that is not imap", starttls.IMAP, starttlstest.Script{{"", "220 mail ESMTP\r\n"}}},
		{"pop3 greeting that is not pop3", starttls.POP3, starttlstest.Script{{"", "220 mail ESMTP\r\n"}}},
		{"pop3 capability list without an end", starttls.POP3, starttlstest.Script{
			{"", "+OK ready\r\n"},
			{"CAPA\r\n", "+OK\r\n" + strings.Repeat("X-CAP\r\n", 100)},
		}},
		{"ldap response for another message", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x0c\x02\x01\x07\x78\x07\x0a\x01\x00\x04\x00\x04\x00"},
		}},
		{"ldap response that is not an extended response", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00"},
		}},
		{"ldap reply that is not ldap", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "HTTP/1.1 400 Bad Request\r\n\r\n"},
		}},
		{"ldap length beyond the bound", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x82\xff\xff"},
		}},
		{"ldap element longer than the message", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x05\x02\x01\x01\x78\x7f"},
		}},
		{"ldap indefinite length", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x80\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00\x00\x00"},
		}},
		{"ldap five-byte length", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x85\x00\x00\x00\x00\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00"},
		}},
		{"ldap four-byte length one over the bound", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, ldapResponse(4, 4, 0, strings.Repeat("x", 4097-32), "")},
		}},
		{"ldap four-byte length of 4 GiB", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x84\xff\xff\xff\xff"},
		}},
		{"ldap four-byte length of 2 GiB", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x84\x80\x00\x00\x00"},
		}},
		{"ldap element with a four-byte length beyond the message", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x0d\x02\x01\x01\x78\x84\x00\x00\x00\x08\x0a\x01\x00\x04\x00"},
		}},
		{"ldap element with a four-byte length of 4 GiB", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x0d\x02\x01\x01\x78\x84\xff\xff\xff\xff\x0a\x01\x00\x04\x00"},
		}},
		{"ldap element with a five-byte length", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x11\x02\x01\x01\x78\x85\x00\x00\x00\x00\x07\x0a\x01\x00\x04\x00\x04\x00"},
		}},
		{"ldap element with an indefinite length", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x0e\x02\x01\x01\x78\x80\x0a\x01\x00\x04\x00\x04\x00\x00\x00"},
		}},
		{"ldap element whose length octets are cut off", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x06\x02\x01\x01\x78\x84\x00"},
		}},
		{"ldap result code with an indefinite length", starttls.LDAP, starttlstest.Script{
			{starttlstest.LDAPStartTLSRequest, "\x30\x08\x02\x01\x01\x78\x03\x0a\x80\x00"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := starttlstest.New(t, tc.script, nil)
			err := starttls.Negotiate(dial(t, srv), tc.protocol)
			require.ErrorIs(t, err, starttls.ErrMalformed)
		})
	}
}

// Synthetic: a server that accepts and says nothing ends at the deadline of
// the connection, not later.
func TestNegotiate_SilentServerEndsAtTheDeadline(t *testing.T) {
	srv := starttlstest.New(t, starttlstest.Script{{"never sent\r\n", ""}}, nil)
	conn, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(200*time.Millisecond)))

	start := time.Now()
	err = starttls.Negotiate(conn, starttls.IMAP)
	require.Error(t, err)
	assert.NotErrorIs(t, err, starttls.ErrNotOffered)
	assert.NotErrorIs(t, err, starttls.ErrMalformed)
	assert.Less(t, time.Since(start), 2*time.Second)
}

// Synthetic: the LDAP response arrives in two segments.
func TestNegotiate_LDAPResponseInTwoSegments(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, len(starttlstest.LDAPStartTLSRequest))
		if _, err := c.Read(buf); err != nil {
			return
		}
		resp := starttlstest.OpenLDAP[0].Reply
		_, _ = c.Write([]byte(resp[:5]))
		time.Sleep(50 * time.Millisecond)
		_, _ = c.Write([]byte(resp[5:]))
		time.Sleep(time.Second)
	}()

	conn, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(3*time.Second)))
	require.NoError(t, starttls.Negotiate(conn, starttls.LDAP))
}

// The server name of the lab's XMPP host, which the fake Prosody expects in
// the stream header.
var xmppLab = starttls.Options{ServerName: "xmpp.lab.test"}

// FTP, XMPP and PostgreSQL: after the upgrade the same connection completes a
// TLS handshake, and the client sent exactly the bytes of the exchange. The
// server replies are the measured ones (see starttlstest).
func TestNegotiateWith_UpgradesAndHandsOverToTLS(t *testing.T) {
	cases := []struct {
		name     string
		protocol string
		opts     starttls.Options
		script   starttlstest.Script
		sent     string
	}{
		// Measured: vsftpd 3.0.5 with ssl_enable=YES.
		{"vsftpd", starttls.FTP, starttls.Options{}, starttlstest.VsftpdFTP, "AUTH TLS\r\n"},
		// Measured: ProFTPD 1.3.8c, greeting over three lines.
		{"proftpd, multi-line greeting", starttls.FTP, starttls.Options{}, starttlstest.ProFTPD, "AUTH TLS\r\n"},
		// Measured: Prosody 13.0.1 on 5222 and 5269.
		{"prosody client stream", starttls.XMPP, xmppLab, starttlstest.ProsodyXMPP, starttlstest.XMPPClientHeader + starttlstest.XMPPStartTLS},
		{"prosody server stream", starttls.XMPPServer, xmppLab, starttlstest.ProsodyXMPPServer, starttlstest.XMPPServerHeader + starttlstest.XMPPStartTLS},
		// Measured: PostgreSQL 17.12 with ssl = on.
		{"postgresql", starttls.Postgres, starttls.Options{}, starttlstest.PostgreSQL, starttlstest.PostgresSSLRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := starttlstest.New(t, tc.script, serverConf(t))
			conn := dial(t, srv)

			require.NoError(t, starttls.NegotiateWith(conn, tc.protocol, tc.opts))
			assert.Equal(t, tc.sent, srv.Received())

			client := tls.Client(conn, &tls.Config{InsecureSkipVerify: true})
			require.NoError(t, client.Handshake())
			cs := client.ConnectionState()
			assert.Equal(t, tls.X25519MLKEM768, cs.CurveID)
			assert.Equal(t, "mail.lab.test", cs.PeerCertificates[0].Subject.CommonName)
		})
	}
}

func TestNegotiateWith_ServerDoesNotOfferTheUpgrade(t *testing.T) {
	cases := []struct {
		name     string
		protocol string
		script   starttlstest.Script
		// reply must appear in the error, when set
		reply string
		// notSent must not appear in what the client sent
		notSent string
	}{
		// Measured: vsftpd 3.0.5 with ssl_enable=NO.
		{"vsftpd without tls", starttls.FTP, starttlstest.VsftpdFTPWithoutTLS, "530 Please login with USER and PASS.", ""},
		// Measured: ProFTPD 1.3.8c without mod_tls.
		{"proftpd without tls", starttls.FTP, starttlstest.ProFTPDWithoutTLS, "500 AUTH not understood", ""},
		// Synthetic: the reply RFC 4217 names for a server that knows AUTH and has no TLS; no target showed this.
		{"ftp 504", starttls.FTP, starttlstest.Script{
			{"", "220 ready\r\n"},
			{"AUTH TLS\r\n", "504 Security mechanism not implemented.\r\n"},
		}, "504 Security mechanism not implemented.", ""},
		// Measured: Prosody 13.0.1 without its tls module, port 5269: features without starttls.
		{"prosody server stream without tls", starttls.XMPPServer, starttlstest.ProsodyXMPPServerWithoutTLS, "", "<starttls"},
		// Synthetic: a server that lists STARTTLS and then refuses it (RFC 6120 section 5.4.2.2); no target showed this.
		{"xmpp failure", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>" +
				"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>"},
			{starttlstest.XMPPStartTLS, "<failure xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:stream>"},
		}, "<failure/>", ""},
		// Synthetic: empty features; no target showed this.
		{"xmpp empty features", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'><stream:features/>"},
		}, "", "<starttls"},
		// Synthetic: a starttls element of another namespace is not the offer; no target showed this.
		{"xmpp starttls in another namespace", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>" +
				"<stream:features><starttls xmlns='urn:example:other'/></stream:features>"},
		}, "", "<starttls"},
		// Measured: PostgreSQL 17.12 with ssl = off.
		{"postgresql without tls", starttls.Postgres, starttlstest.PostgreSQLWithoutTLS, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := starttlstest.New(t, tc.script, nil)
			err := starttls.NegotiateWith(dial(t, srv), tc.protocol, xmppLab)
			require.ErrorIs(t, err, starttls.ErrNotOffered)
			if tc.reply != "" {
				assert.ErrorContains(t, err, tc.reply)
			}
			if tc.notSent != "" {
				assert.NotContains(t, srv.Received(), tc.notSent)
			}
		})
	}
}

// A server that ends the session before the upgrade is a question says
// nothing about TLS: the error carries its reply and is not ErrNotOffered.
func TestNegotiateWith_ServerRefusesTheSession(t *testing.T) {
	cases := []struct {
		name     string
		protocol string
		opts     starttls.Options
		script   starttlstest.Script
		reply    string
	}{
		// Measured: Prosody 13.0.1 asked for a host it does not serve. No
		// server name is given, so the stream is opened for the remote IP.
		{
			"prosody unknown host", starttls.XMPP, starttls.Options{}, starttlstest.ProsodyXMPPUnknownHost,
			"XMPP stream error host-unknown: This server does not serve 127.0.0.1",
		},
		// Measured: Prosody 13.0.1 without its tls module, port 5222.
		{
			"prosody client stream without tls", starttls.XMPP, xmppLab, starttlstest.ProsodyXMPPWithoutTLS,
			"XMPP stream error undefined-condition: No stream features to proceed with",
		},
		// Synthetic: a stream error in reply to STARTTLS; no target showed this.
		{"xmpp stream error on the command", starttls.XMPP, xmppLab, starttlstest.Script{
			{starttlstest.XMPPClientHeader, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>" +
				"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>"},
			{starttlstest.XMPPStartTLS, "<stream:error><policy-violation xmlns='urn:ietf:params:xml:ns:xmpp-streams'/></stream:error></stream:stream>"},
		}, "XMPP stream error policy-violation"},
		// Synthetic: a server that closes the stream without an error; no target showed this.
		{"xmpp stream closed", starttls.XMPP, xmppLab, starttlstest.Script{
			{starttlstest.XMPPClientHeader, "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'></stream:stream>"},
		}, "the server closed the XMPP stream"},
		// Synthetic: FTP servers that take no session; no target showed this.
		{"ftp 421 greeting", starttls.FTP, starttls.Options{}, starttlstest.Script{
			{"", "421 Too many connections, try again later.\r\n"},
		}, "421 Too many connections, try again later."},
		{"ftp 421 on the command", starttls.FTP, starttls.Options{}, starttlstest.Script{
			{"", "220 ready\r\n"},
			{"AUTH TLS\r\n", "421 Service not available, closing control connection.\r\n"},
		}, "421 Service not available, closing control connection."},
		// Synthetic: a PostgreSQL ErrorResponse of protocol 3 in place of the
		// answer, hand-built from the documented message format; no target
		// showed this.
		{"postgresql error message", starttls.Postgres, starttls.Options{}, starttlstest.Script{
			{starttlstest.PostgresSSLRequest, "E\x00\x00\x00\x3bSFATAL\x00VFATAL\x00C53300\x00Msorry, too many clients already\x00\x00"},
		}, "PostgreSQL error: FATAL: sorry, too many clients already"},
		// Synthetic: the error of a server before protocol 3, one string; no target showed this.
		{"postgresql error string", starttls.Postgres, starttls.Options{}, starttlstest.Script{
			{starttlstest.PostgresSSLRequest, "EFATAL:  unsupported frontend protocol\n\x00"},
		}, "PostgreSQL error: FATAL:  unsupported frontend protocol"},
		// Synthetic: an error that the server cuts off; no target showed this.
		{"postgresql error cut off", starttls.Postgres, starttls.Options{}, starttlstest.Script{
			{starttlstest.PostgresSSLRequest, "E\x00\x00\x00\x3bSFATAL\x00Msorry"},
		}, "PostgreSQL error: FATAL: sorry"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := starttlstest.NewClosing(t, tc.script)
			err := starttls.NegotiateWith(dial(t, srv), tc.protocol, tc.opts)
			require.ErrorIs(t, err, starttls.ErrRefused)
			assert.NotErrorIs(t, err, starttls.ErrNotOffered)
			assert.ErrorContains(t, err, tc.reply)
		})
	}
}

// Synthetic: shapes FTP and XMPP allow that the measured servers did not use.
func TestNegotiateWith_AcceptsOtherValidReplies(t *testing.T) {
	cases := []struct {
		name     string
		protocol string
		script   starttlstest.Script
	}{
		{"ftp replies without text", starttls.FTP, starttlstest.Script{
			{"", "220\r\n"},
			{"AUTH TLS\r\n", "234\r\n"},
		}},
		{"ftp greeting with lines that start with digits", starttls.FTP, starttlstest.Script{
			{"", "220-ready\r\n2026 was a good year\r\n220-still the banner\r\n\r\n220 ready\r\n"},
			{"AUTH TLS\r\n", "234-one\r\n234 two\r\n"},
		}},
		{"xmpp with other prefixes, quotes and whitespace", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<s:stream xmlns=\"jabber:client\" xmlns:s=\"http://etherx.jabber.org/streams\" version=\"1.0\">\n" +
				"<s:features>\n<mechanisms xmlns=\"urn:ietf:params:xml:ns:xmpp-sasl\"><mechanism>PLAIN</mechanism></mechanisms>\n" +
				"<t:starttls xmlns:t=\"urn:ietf:params:xml:ns:xmpp-tls\"></t:starttls>\n</s:features>"},
			{starttlstest.XMPPStartTLS, "\n<proceed xmlns=\"urn:ietf:params:xml:ns:xmpp-tls\"></proceed>"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := starttlstest.New(t, tc.script, serverConf(t))
			conn := dial(t, srv)
			require.NoError(t, starttls.NegotiateWith(conn, tc.protocol, xmppLab))
			require.NoError(t, tls.Client(conn, &tls.Config{InsecureSkipVerify: true}).Handshake())
		})
	}
}

// Synthetic: replies that are not valid for FTP, XMPP or PostgreSQL, or that
// exceed the bounds of the reader. None of them may start a handshake.
func TestNegotiateWith_RejectsMalformedReplies(t *testing.T) {
	xmppOpen := "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
	xmppFeatures := xmppOpen + "<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>"
	cases := []struct {
		name     string
		protocol string
		script   starttlstest.Script
	}{
		{"ftp greeting that is not ftp", starttls.FTP, starttlstest.Script{{"", "SSH-2.0-OpenSSH_10.0\r\n"}}},
		{"ftp greeting without an end", starttls.FTP, starttlstest.Script{
			{"", "220-banner\r\n" + strings.Repeat("more banner\r\n", 100)},
		}},
		{"ftp line longer than the bound", starttls.FTP, starttlstest.Script{
			{"", "220 " + strings.Repeat("x", 5000) + "\r\n"},
		}},
		{"ftp reply to the command that is not ftp", starttls.FTP, starttlstest.Script{
			{"", "220 ready\r\n"},
			{"AUTH TLS\r\n", "go ahead\r\n"},
		}},
		{"cleartext after the ftp go-ahead", starttls.FTP, starttlstest.Script{
			{"", "220 ready\r\n"},
			{"AUTH TLS\r\n", "234 go ahead\r\n230 injected\r\n"},
		}},
		{"xmpp reply that is not xml", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, "220 mail ESMTP\r\n"},
		}},
		{"xmpp reply that is another xml document", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, "<html><body>400 Bad Request</body></html>"},
		}},
		{"xmpp stream element of another namespace", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, "<stream xmlns='jabber:client' version='1.0'><features/>"},
		}},
		{"xmpp stream that starts with a stanza", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, xmppOpen + "<message/>"},
		}},
		{"xmpp that is not well formed", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, xmppOpen + "<stream:features><starttls></mechanisms></stream:features>"},
		}},
		{"xmpp text between elements", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, xmppOpen + "hello<stream:features/>"},
		}},
		{"xmpp features longer than the bound", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, xmppOpen + "<stream:features>" + strings.Repeat("<x xmlns='urn:example:x'/>", 3000)},
		}},
		{"xmpp reply to the command that is neither proceed nor failure", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, xmppFeatures},
			{starttlstest.XMPPStartTLS, "<success xmlns='urn:ietf:params:xml:ns:xmpp-sasl'/>"},
		}},
		{"xmpp proceed of another namespace", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, xmppFeatures},
			{starttlstest.XMPPStartTLS, "<proceed xmlns='urn:example:other'/>"},
		}},
		{"cleartext after the xmpp go-ahead", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, xmppFeatures},
			{starttlstest.XMPPStartTLS, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/><stream:features/>"},
		}},
		{"postgresql reply that is http", starttls.Postgres, starttlstest.Script{
			{starttlstest.PostgresSSLRequest, "HTTP/1.1 400 Bad Request\r\n\r\n"},
		}},
		{"postgresql reply in lower case", starttls.Postgres, starttlstest.Script{
			{starttlstest.PostgresSSLRequest, "s"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := starttlstest.New(t, tc.script, nil)
			start := time.Now()
			err := starttls.NegotiateWith(dial(t, srv), tc.protocol, xmppLab)
			require.ErrorIs(t, err, starttls.ErrMalformed)
			// Malformed is decided on what was read, not at the deadline.
			assert.Less(t, time.Since(start), 2*time.Second)
		})
	}
}

// Synthetic: a server that closes the connection in the middle of its reply.
// That is neither an answer about TLS nor a malformed reply; the error of the
// connection is returned.
func TestNegotiateWith_TruncatedReplies(t *testing.T) {
	xmppOpen := "<stream:stream xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>"
	cases := []struct {
		name     string
		protocol string
		script   starttlstest.Script
	}{
		{"ftp greeting without a line end", starttls.FTP, starttlstest.Script{{"", "220 read"}}},
		{"ftp greeting cut between its lines", starttls.FTP, starttlstest.Script{{"", "220-banner\r\n more\r\n"}}},
		{"ftp no reply to the command", starttls.FTP, starttlstest.Script{{"", "220 ready\r\n"}, {"AUTH TLS\r\n", ""}}},
		{"ftp reply to the command cut", starttls.FTP, starttlstest.Script{{"", "220 ready\r\n"}, {"AUTH TLS\r\n", "23"}}},
		{"xmpp no reply", starttls.XMPP, starttlstest.Script{{starttlstest.XMPPClientHeader, ""}}},
		{"xmpp stream header cut", starttls.XMPP, starttlstest.Script{{starttlstest.XMPPClientHeader, "<?xml version='1.0'?><stream:stream xmlns='jabber:cl"}}},
		{"xmpp no features", starttls.XMPP, starttlstest.Script{{starttlstest.XMPPClientHeader, xmppOpen}}},
		{"xmpp features cut", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, xmppOpen + "<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><requi"},
		}},
		{"xmpp no reply to the command", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, xmppOpen + "<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>"},
			{starttlstest.XMPPStartTLS, ""},
		}},
		{"xmpp proceed cut", starttls.XMPP, starttlstest.Script{
			{starttlstest.XMPPClientHeader, xmppOpen + "<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>"},
			{starttlstest.XMPPStartTLS, "<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'"},
		}},
		{"postgresql no reply", starttls.Postgres, starttlstest.Script{{starttlstest.PostgresSSLRequest, ""}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := starttlstest.NewClosing(t, tc.script)
			err := starttls.NegotiateWith(dial(t, srv), tc.protocol, xmppLab)
			require.Error(t, err)
			assert.NotErrorIs(t, err, starttls.ErrNotOffered)
			assert.NotErrorIs(t, err, starttls.ErrRefused)
			assert.NotErrorIs(t, err, starttls.ErrMalformed)
		})
	}
}

// Synthetic: bytes behind the S of PostgreSQL. The exchange takes the S and
// nothing else, so they are still on the connection, where the TLS client
// reads them as a record and fails; none of them is taken as cleartext.
func TestNegotiate_PostgresReadsOneByte(t *testing.T) {
	script := starttlstest.Script{{starttlstest.PostgresSSLRequest, "Sinjected"}}

	conn := dial(t, starttlstest.New(t, script, nil))
	require.NoError(t, starttls.Negotiate(conn, starttls.Postgres))
	rest := make([]byte, len("injected"))
	_, err := io.ReadFull(conn, rest)
	require.NoError(t, err)
	assert.Equal(t, "injected", string(rest))

	conn = dial(t, starttlstest.New(t, script, serverConf(t)))
	require.NoError(t, starttls.Negotiate(conn, starttls.Postgres))
	require.Error(t, tls.Client(conn, &tls.Config{InsecureSkipVerify: true}).Handshake())
}

// Synthetic: a server name is written into the stream header as XML text.
func TestXMPPStreamHeader(t *testing.T) {
	assert.Equal(t, starttlstest.XMPPClientHeader, starttls.XMPPStreamHeader("jabber:client", "xmpp.lab.test"))
	assert.Equal(t, starttlstest.XMPPServerHeader, starttls.XMPPStreamHeader("jabber:server", "xmpp.lab.test"))
	assert.Contains(t, starttls.XMPPStreamHeader("jabber:client", "a'b<c&d"), " to='a&#39;b&lt;c&amp;d' ")
}

// The function of UpgradeWith opens the XMPP stream for the server name.
func TestUpgradeWith(t *testing.T) {
	srv := starttlstest.New(t, starttlstest.ProsodyXMPP, serverConf(t))
	fn, err := starttls.UpgradeWith(starttls.XMPP, xmppLab)
	require.NoError(t, err)
	conn := dial(t, srv)
	require.NoError(t, fn(conn))
	require.NoError(t, tls.Client(conn, &tls.Config{InsecureSkipVerify: true}).Handshake())
	assert.Equal(t, starttlstest.XMPPClientHeader+starttlstest.XMPPStartTLS, srv.Received())

	_, err = starttls.UpgradeWith("mysql", xmppLab)
	require.Error(t, err)
}

func TestNegotiate_EmptySendsNothing(t *testing.T) {
	srv := starttlstest.New(t, starttlstest.Script{{"never sent\r\n", ""}}, nil)
	require.NoError(t, starttls.Negotiate(dial(t, srv), ""))
	assert.Empty(t, srv.Received())
}

func TestUpgrade(t *testing.T) {
	fn, err := starttls.Upgrade("")
	require.NoError(t, err)
	assert.Nil(t, fn)

	_, err = starttls.Upgrade("mysql")
	require.ErrorContains(t, err, "must be one of: smtp, imap, pop3, ldap, ftp, xmpp, xmpp-server, postgres")

	// The function runs the protocol's exchange on the connection it gets.
	srv := starttlstest.New(t, starttlstest.DovecotPOP3, serverConf(t))
	fn, err = starttls.Upgrade(starttls.POP3)
	require.NoError(t, err)
	conn := dial(t, srv)
	require.NoError(t, fn(conn))
	require.NoError(t, tls.Client(conn, &tls.Config{InsecureSkipVerify: true}).Handshake())
	assert.Equal(t, "CAPA\r\nSTLS\r\n", srv.Received())
}

func TestEHLOName(t *testing.T) {
	assert.Equal(t, "[192.0.2.10]", starttls.EHLOName(&net.TCPAddr{IP: net.ParseIP("192.0.2.10")}))
	assert.Equal(t, "[IPv6:2001:db8::1]", starttls.EHLOName(&net.TCPAddr{IP: net.ParseIP("2001:db8::1")}))
	assert.Equal(t, "[127.0.0.1]", starttls.EHLOName(&net.UnixAddr{Name: "/tmp/x", Net: "unix"}))
}

func TestForPort(t *testing.T) {
	want := map[int64]string{
		25: starttls.SMTP, 587: starttls.SMTP, 143: starttls.IMAP, 110: starttls.POP3, 389: starttls.LDAP,
		21: starttls.FTP, 5222: starttls.XMPP, 5269: starttls.XMPPServer, 5432: starttls.Postgres,
		// TLS from the first byte
		443: "", 465: "", 993: "", 995: "", 636: "", 8443: "", 990: "", 5223: "",
	}
	for port, protocol := range want {
		assert.Equal(t, protocol, starttls.ForPort(port), "port %d", port)
	}
}

func TestValid(t *testing.T) {
	for _, p := range []string{"", "smtp", "imap", "pop3", "ldap", "ftp", "xmpp", "xmpp-server", "postgres"} {
		assert.True(t, starttls.Valid(p), p)
	}
	for _, p := range []string{"SMTP", "mysql", "postgresql", "xmpp-client", "starttls", "true", "none"} {
		assert.False(t, starttls.Valid(p), p)
	}
}

// Synthetic: covers how often Retry calls dial; the servers it runs against
// are covered by the tests of its callers.
func TestRetry(t *testing.T) {
	delays := starttls.RetryDelays
	starttls.RetryDelays = []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() { starttls.RetryDelays = delays })

	busy := &textproto.Error{Code: 421, Msg: "too many connections"}
	attempts := func(exhausted *atomic.Bool, errs ...error) (int, error) {
		n := 0
		_, err := starttls.Retry(func() (int, error) {
			n++
			return n, errs[min(n, len(errs))-1]
		}, exhausted)
		return n, err
	}

	n, err := attempts(nil, busy, nil)
	assert.Equal(t, 2, n, "a temporary refusal is retried")
	assert.NoError(t, err)

	n, err = attempts(nil, &textproto.Error{Code: 554, Msg: "denied"})
	assert.Equal(t, 1, n, "a permanent refusal is not")
	assert.Error(t, err)

	var exhausted atomic.Bool
	n, err = attempts(&exhausted, busy)
	assert.Equal(t, 3, n, "the first attempt and one per delay")
	assert.ErrorIs(t, err, busy)
	assert.True(t, exhausted.Load())

	n, _ = attempts(&exhausted, busy)
	assert.Equal(t, 1, n, "a caller that shares exhausted does not wait again")
}
