// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package starttls_test

import (
	"crypto/tls"
	"net"
	"strings"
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

func TestNegotiate_EmptySendsNothing(t *testing.T) {
	srv := starttlstest.New(t, starttlstest.Script{{"never sent\r\n", ""}}, nil)
	require.NoError(t, starttls.Negotiate(dial(t, srv), ""))
	assert.Empty(t, srv.Received())
}

func TestUpgrade(t *testing.T) {
	fn, err := starttls.Upgrade("")
	require.NoError(t, err)
	assert.Nil(t, fn)

	_, err = starttls.Upgrade("ftp")
	require.ErrorContains(t, err, "must be one of")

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
		// TLS from the first byte
		443: "", 465: "", 993: "", 995: "", 636: "", 8443: "",
	}
	for port, protocol := range want {
		assert.Equal(t, protocol, starttls.ForPort(port), "port %d", port)
	}
}

func TestValid(t *testing.T) {
	for _, p := range []string{"", "smtp", "imap", "pop3", "ldap"} {
		assert.True(t, starttls.Valid(p), p)
	}
	for _, p := range []string{"SMTP", "ftp", "starttls", "true", "none"} {
		assert.False(t, starttls.Valid(p), p)
	}
}
