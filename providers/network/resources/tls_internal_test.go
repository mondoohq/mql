// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/tls"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/connection"
	"go.mondoo.com/mql/providers/network/resources/tlsshake/starttls/starttlstest"
)

func testSocket(address string, port int) *mqlSocket {
	s := &mqlSocket{
		Protocol: plugin.TValue[string]{Data: "tcp", State: plugin.StateIsSet},
		Port:     plugin.TValue[int64]{Data: int64(port), State: plugin.StateIsSet},
		Address:  plugin.TValue[string]{Data: address, State: plugin.StateIsSet},
	}
	s.__id = "tcp://" + address + ":" + strconv.Itoa(port)
	return s
}

// testTls builds a tls resource on a socket the way port.tls and initTls do:
// socket and domain name set, starttls only when a caller chose one.
func testTls(conn plugin.Connection, socket *mqlSocket, explicit string) *mqlTls {
	res := &mqlTls{
		MqlRuntime: &plugin.Runtime{Connection: conn},
		Socket:     plugin.TValue[*mqlSocket]{Data: socket, State: plugin.StateIsSet},
		DomainName: plugin.TValue[string]{Data: "", State: plugin.StateIsSet},
	}
	if explicit != "" {
		res.Starttls = plugin.TValue[string]{Data: explicit, State: plugin.StateIsSet}
	}
	return res
}

func hostConn(scheme, host string, port int32) *connection.HostConnection {
	return &connection.HostConnection{Conf: &inventory.Config{Runtime: scheme, Host: host, Port: port}}
}

func TestTlsStarttls_FollowsPortAndScheme(t *testing.T) {
	cases := []struct {
		name   string
		conn   plugin.Connection
		socket *mqlSocket
		want   string
	}{
		{"mail port", hostConn("", "mail.example", 25), testSocket("mail.example", 25), "smtp"},
		{"submission", hostConn("", "mail.example", 587), testSocket("mail.example", 587), "smtp"},
		{"imap", hostConn("", "mail.example", 143), testSocket("mail.example", 143), "imap"},
		{"pop3", hostConn("", "mail.example", 110), testSocket("mail.example", 110), "pop3"},
		{"ldap", hostConn("", "dir.example", 389), testSocket("dir.example", 389), "ldap"},
		{"implicit tls ports", hostConn("", "mail.example", 465), testSocket("mail.example", 465), ""},
		{"https", hostConn("", "www.example", 443), testSocket("www.example", 443), ""},
		{"scheme on another port", hostConn("smtp", "mail.example", 2525), testSocket("mail.example", 2525), "smtp"},
		{"scheme without a port", hostConn("ldap", "dir.example", 0), testSocket("dir.example", 389), "ldap"},
		{"tls scheme on a mail port", hostConn("https", "odd.example", 25), testSocket("odd.example", 25), ""},
		// The scheme describes the scanned endpoint only: another socket on
		// the same asset goes by its port.
		{"another port of the asset", hostConn("smtp", "mail.example", 2525), testSocket("mail.example", 8443), ""},
		{"another host", hostConn("smtp", "mail.example", 2525), testSocket("other.example", 2525), ""},
		// port.tls builds the resource from a listening socket, with whatever
		// connection the runtime has.
		{"socket of a listening port", nil, testSocket("127.0.0.1", 143), "imap"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := testTls(tc.conn, tc.socket, "").GetStarttls()
			require.NoError(t, got.Error)
			assert.Equal(t, tc.want, got.Data)
		})
	}
}

func TestTlsUpgradeProtocol_ExplicitValueWins(t *testing.T) {
	conn := hostConn("", "mail.example", 25)

	forced := testTls(conn, testSocket("mail.example", 25), "none")
	upgrade, err := forced.upgradeProtocol()
	require.NoError(t, err)
	assert.Equal(t, "", upgrade)
	assert.Equal(t, "none", forced.GetStarttls().Data)

	chosen := testTls(conn, testSocket("mail.example", 2525), "smtp")
	upgrade, err = chosen.upgradeProtocol()
	require.NoError(t, err)
	assert.Equal(t, "smtp", upgrade)
}

// Two tls resources on one socket are different endpoints when one of them
// names an upgrade, so they must not share a cache entry.
func TestTlsID_ExplicitStarttlsIsPartOfTheIdentity(t *testing.T) {
	socket := testSocket("mail.example", 25)
	byPort, err := testTls(nil, socket, "").id()
	require.NoError(t, err)
	forced, err := testTls(nil, socket, "none").id()
	require.NoError(t, err)
	assert.Equal(t, "tls+tcp://mail.example:25", byPort)
	assert.NotEqual(t, byPort, forced)
}

func TestInitTls_ValidatesStarttls(t *testing.T) {
	socket := llx.ResourceData(testSocket("mail.example", 25), "socket")

	_, _, err := initTls(nil, map[string]*llx.RawData{"socket": socket, "starttls": llx.StringData("ftp")})
	require.ErrorContains(t, err, "starttls must be one of")

	args, _, err := initTls(nil, map[string]*llx.RawData{"socket": socket, "starttls": llx.StringData("imap")})
	require.NoError(t, err)
	assert.Equal(t, "imap", args["starttls"].Value)

	// An empty value is not a choice; the port decides.
	args, _, err = initTls(nil, map[string]*llx.RawData{"socket": socket, "starttls": llx.StringData("")})
	require.NoError(t, err)
	assert.NotContains(t, args, "starttls")
}

// The Go handshake behind negotiatedGroup and the certificate collection both
// run after the upgrade. Server lines measured: Dovecot 2.4.2 (see starttlstest).
func TestTls_NegotiatedGroupAndCertificatesBehindStartTLS(t *testing.T) {
	conf := &tls.Config{Certificates: []tls.Certificate{starttlstest.Certificate(t, "mail.lab.test")}}
	srv := starttlstest.New(t, starttlstest.DovecotIMAP, conf)
	port := strconv.Itoa(srv.Port())

	certs, nonSni, nonSniErr, err := gatherTlsCertificates("tcp", "127.0.0.1", port, "mail.lab.test", "imap")
	require.NoError(t, err)
	require.NoError(t, nonSniErr)
	require.Len(t, certs, 1)
	assert.Equal(t, "mail.lab.test", certs[0].Subject.CommonName)
	assert.Empty(t, nonSni)

	socket := testSocket("127.0.0.1", srv.Port())
	res := testTls(nil, socket, "imap")
	group, err := res.negotiatedGroup(socket, "mail.lab.test")
	require.NoError(t, err)
	assert.Equal(t, "X25519MLKEM768", group)
	version, err := res.negotiatedVersion(socket, "mail.lab.test")
	require.NoError(t, err)
	assert.Equal(t, "TLS 1.3", version)
}

// Measured: Postfix 3.10.6 with smtpd_tls_security_level = none. The fields
// are null and there is no error, as on any port without TLS.
func TestTls_StartTLSNotOfferedIsNull(t *testing.T) {
	srv := starttlstest.New(t, starttlstest.PostfixSMTPWithoutTLS, nil)
	socket := testSocket("127.0.0.1", srv.Port())
	res := testTls(nil, socket, "smtp")

	group, err := res.negotiatedGroup(socket, "")
	require.NoError(t, err)
	assert.Equal(t, "", group)
	assert.NotZero(t, res.NegotiatedGroup.State&plugin.StateIsNull)
	assert.NotZero(t, res.Params.State&plugin.StateIsNull)
}

// Synthetic: the port answers with another protocol; no target showed this.
func TestTls_StartTLSMalformedReplyIsMalformedData(t *testing.T) {
	srv := starttlstest.New(t, starttlstest.Script{{"", "SSH-2.0-OpenSSH_10.0\r\n"}}, nil)
	socket := testSocket("127.0.0.1", srv.Port())
	res := testTls(nil, socket, "smtp")

	_, err := res.negotiatedGroup(socket, "")
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

// A port mapped to TLS from the first byte gets a ClientHello and nothing else.
func TestTls_NoUpgradeOnOtherPorts(t *testing.T) {
	srv := starttlstest.New(t, starttlstest.Script{{"never sent\r\n", ""}}, nil)
	socket := testSocket("127.0.0.1", srv.Port())
	res := testTls(nil, socket, "")

	_, _ = res.negotiatedGroup(socket, "")
	assert.Equal(t, "", res.GetStarttls().Data)
	assert.NotContains(t, srv.Received(), "EHLO")
	assert.NotContains(t, srv.Received(), "CAPA")
}
