// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tlsshake

import (
	"bytes"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// handshakeMsg frames a handshake message body.
func handshakeMsg(typ byte, body []byte) []byte {
	return append(append([]byte{typ}, int3bytes(len(body))...), body...)
}

// serverHello12 builds a ServerHello body choosing the suite.
func serverHello12(version string, suite string) []byte {
	var b bytes.Buffer
	b.WriteString(VERSIONS[version])
	b.Write(make([]byte, 32))
	b.WriteByte(0) // session ID length
	b.WriteString(suite)
	b.WriteByte(0) // compression method
	return b.Bytes()
}

// ecdheSKE builds an ECDHE ServerKeyExchange body (RFC 8422 5.4) for the curve,
// signed with the scheme; an empty scheme leaves out the TLS 1.2 field.
func ecdheSKE(curve string, scheme string) []byte {
	var b bytes.Buffer
	b.WriteByte(3) // named_curve
	b.WriteString(curve)
	b.WriteByte(32)
	b.Write(make([]byte, 32))
	b.WriteString(scheme)
	b.Write(int2bytes(4))
	b.Write([]byte{1, 2, 3, 4})
	return b.Bytes()
}

// dheSKE builds a DHE ServerKeyExchange body (RFC 5246 7.4.3) with a prime of
// the given bit size.
func dheSKE(bits int, scheme string) []byte {
	p := make([]byte, (bits+7)/8)
	p[0] = 0x80 >> ((8 - bits%8) % 8)
	p[len(p)-1] = 0xff
	var b bytes.Buffer
	b.Write(int2bytes(len(p)))
	b.Write(p)
	b.Write(int2bytes(1))
	b.WriteByte(2)
	b.Write(int2bytes(len(p)))
	b.Write(make([]byte, len(p)))
	b.WriteString(scheme)
	b.Write(int2bytes(4))
	b.Write([]byte{1, 2, 3, 4})
	return b.Bytes()
}

// records splits handshake bytes into TLS records of at most size bytes.
func records(data []byte, size int) []byte {
	var res []byte
	for len(data) > 0 {
		n := min(size, len(data))
		res = append(res, constructTLSMsg(CONTENT_TYPE_Handshake, data[:n], []byte(VERSIONS["tls1.2"]))...)
		data = data[n:]
	}
	return res
}

const (
	suiteECDHE      = "\xc0\x2f" // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	suiteECDHEECDSA = "\xc0\x2b" // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	suiteDHE        = "\x00\x9e" // TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
)

func TestParseServerKeyExchange(t *testing.T) {
	cases := []struct {
		name   string
		data   []byte
		ecdhe  bool
		tls12  bool
		want   serverKeyExchange
		hasErr bool
	}{
		// Synthetic: the RFC 8422 5.4 shape for x25519 signed with
		// rsa_pss_rsae_sha256.
		{"ecdhe x25519", ecdheSKE("\x00\x1d", "\x08\x04"), true, true, serverKeyExchange{curve: "\x00\x1d", scheme: "\x08\x04"}, false},
		// Synthetic: TLS 1.0 and 1.1 have no SignatureAndHashAlgorithm field.
		{"ecdhe before TLS 1.2", ecdheSKE("\x00\x17", ""), true, false, serverKeyExchange{curve: "\x00\x17"}, false},
		// Synthetic: a 1024-bit and a 2048-bit prime, the sizes badssl.com's
		// dh1024 and dh2048 hosts serve.
		{"dhe 1024", dheSKE(1024, "\x04\x01"), false, true, serverKeyExchange{dhBits: 1024, scheme: "\x04\x01"}, false},
		{"dhe 2048", dheSKE(2048, "\x08\x04"), false, true, serverKeyExchange{dhBits: 2048, scheme: "\x08\x04"}, false},
		// Synthetic: a prime whose top byte is not full counts its bits, not
		// its bytes.
		{"dhe 1023", dheSKE(1023, "\x04\x01"), false, true, serverKeyExchange{dhBits: 1023, scheme: "\x04\x01"}, false},
		// Synthetic: malformed messages.
		{"explicit curve", []byte{1, 0, 0, 0}, true, true, serverKeyExchange{}, true},
		{"ecdhe too short", []byte{3, 0}, true, true, serverKeyExchange{}, true},
		{"ecdhe without signature", ecdheSKE("\x00\x1d", "")[:36], true, true, serverKeyExchange{curve: "\x00\x1d"}, true},
		{"dhe prime runs past the message", []byte{0x01, 0x00, 0xff}, false, true, serverKeyExchange{}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got serverKeyExchange
			err := parseServerKeyExchange(tc.data, tc.ecdhe, tc.tls12, &got)
			if tc.hasErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestReadServerKeyExchange(t *testing.T) {
	flight := func(sh, ske []byte) []byte {
		var b []byte
		b = append(b, handshakeMsg(HANDSHAKE_TYPE_ServerHello, sh)...)
		// a certificate message larger than one record
		b = append(b, handshakeMsg(HANDSHAKE_TYPE_Certificate, make([]byte, 20000))...)
		b = append(b, handshakeMsg(HANDSHAKE_TYPE_ServerKeyExchange, ske)...)
		b = append(b, handshakeMsg(HANDSHAKE_TYPE_ServerHelloDone, nil)...)
		return b
	}

	t.Run("messages spanning records", func(t *testing.T) {
		// Synthetic: a long chain splits handshake messages across records.
		data := records(flight(serverHello12("tls1.2", suiteECDHE), ecdheSKE("\x00\x18", "\x04\x03")), 1000)
		got, err := readServerKeyExchange(bytes.NewReader(data), []string{suiteECDHE})
		require.NoError(t, err)
		assert.Equal(t, &serverKeyExchange{curve: "\x00\x18", scheme: "\x04\x03"}, got)
	})

	t.Run("dhe", func(t *testing.T) {
		// Synthetic: the DHE suite decides the ServerKeyExchange shape.
		data := records(flight(serverHello12("tls1.2", suiteDHE), dheSKE(2048, "\x08\x04")), 1<<14)
		got, err := readServerKeyExchange(bytes.NewReader(data), []string{suiteDHE})
		require.NoError(t, err)
		assert.Equal(t, &serverKeyExchange{dhBits: 2048, scheme: "\x08\x04"}, got)
	})

	t.Run("alert refuses", func(t *testing.T) {
		// Synthetic: a handshake_failure alert answers an offer the server
		// shares nothing with.
		data := constructTLSMsg(CONTENT_TYPE_Alert, []byte{2, 0x28}, []byte(VERSIONS["tls1.2"]))
		got, err := readServerKeyExchange(bytes.NewReader(data), []string{suiteECDHE})
		require.NoError(t, err)
		assert.True(t, got.refused)
	})

	t.Run("close refuses", func(t *testing.T) {
		// Synthetic: some servers close the connection instead of alerting.
		got, err := readServerKeyExchange(bytes.NewReader(nil), []string{suiteECDHE})
		require.NoError(t, err)
		assert.True(t, got.refused)
	})

	t.Run("suite not offered", func(t *testing.T) {
		// Synthetic: a ServerHello with a suite the probe did not offer says
		// nothing about the offer.
		data := records(flight(serverHello12("tls1.2", suiteDHE), dheSKE(2048, "\x08\x04")), 1<<14)
		_, err := readServerKeyExchange(bytes.NewReader(data), []string{suiteECDHE})
		assert.Error(t, err)
	})

	t.Run("truncated after ServerHello", func(t *testing.T) {
		// Synthetic: a connection closed mid-handshake is an error, not a
		// refusal.
		data := records(handshakeMsg(HANDSHAKE_TYPE_ServerHello, serverHello12("tls1.2", suiteECDHE)), 1<<14)
		_, err := readServerKeyExchange(bytes.NewReader(data), []string{suiteECDHE})
		assert.Error(t, err)
	})
}

func TestKeyExchange12Hello(t *testing.T) {
	// Synthetic: the probe offers exactly the suites and the groups it tests.
	s := New("tcp", "example.com", "127.0.0.1", 443)
	msg, err := s.keyExchange12Hello([]string{suiteECDHE}, []string{"\x00\x1e"})
	require.NoError(t, err)
	assert.Equal(t, []string{suiteECDHE}, offeredCipherIDs(msg[5:]))
	assert.Equal(t, []string{"\x00\x1e"}, offeredGroups(msg[5:]))
	assert.Equal(t, VERSIONS["tls1.2"], string(msg[9:11]))
}

// ecdheSuites are the ECDHE suites of either certificate type.
var ecdheSuites = append(slices.Clone(ecdheRSASuites), ecdheECDSASuites...)

func TestKeyExchange12Suites(t *testing.T) {
	require.NotEmpty(t, ecdheRSASuites)
	require.NotEmpty(t, ecdheECDSASuites)
	require.NotEmpty(t, dheSuites)
	for _, id := range ecdheRSASuites {
		assert.True(t, strings.HasPrefix(ALL_CIPHERS[id], "TLS_ECDHE_RSA_"), ALL_CIPHERS[id])
		assert.True(t, isECDHE(id), ALL_CIPHERS[id])
	}
	for _, id := range ecdheECDSASuites {
		assert.True(t, strings.HasPrefix(ALL_CIPHERS[id], "TLS_ECDHE_ECDSA_"), ALL_CIPHERS[id])
		assert.True(t, isECDHE(id), ALL_CIPHERS[id])
	}
	for _, id := range dheSuites {
		name := ALL_CIPHERS[id]
		assert.True(t, strings.HasPrefix(name, "TLS_DHE_RSA_") || strings.HasPrefix(name, "TLS_DHE_DSS_"), name)
		assert.False(t, isECDHE(id), name)
	}
	assert.Contains(t, ecdheRSASuites, suiteECDHE)
	assert.Contains(t, ecdheECDSASuites, suiteECDHEECDSA)
	assert.Contains(t, dheSuites, suiteDHE)
}

// kexServer is a TLS 1.2 endpoint that answers an ECDHE offer with the first
// offered curve it accepts and a DHE offer with a prime of dhBits. With
// ecdsaCurve set it has an ECDSA certificate on that curve, which it prefers
// whenever ECDHE_ECDSA suites are offered and which needs the curve offered
// (RFC 8422 5.1.1); with rsa set it has an RSA certificate.
type kexServer struct {
	curves     []string
	rsa        bool
	ecdsaCurve string
	dhBits     int
	scheme     string
}

func (k kexServer) start(t *testing.T) int {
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
			go k.answer(conn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func (k kexServer) answer(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return
	}
	body := make([]byte, bytes2int(header[3:5]))
	if _, err := io.ReadFull(conn, body); err != nil {
		return
	}
	alert := constructTLSMsg(CONTENT_TYPE_Alert, []byte{2, 0x28}, []byte(VERSIONS["tls1.2"]))
	suites := offeredCipherIDs(body)
	groups := offeredGroups(body)
	offers := func(list []string) bool {
		return slices.ContainsFunc(suites, func(id string) bool { return slices.Contains(list, id) })
	}

	var sh, ske []byte
	switch {
	case offers(ecdheSuites):
		i := slices.IndexFunc(groups, func(g string) bool { return slices.Contains(k.curves, g) })
		if i < 0 {
			_, _ = conn.Write(alert)
			return
		}
		var suite string
		switch {
		case k.ecdsaCurve != "" && offers(ecdheECDSASuites):
			if !slices.Contains(groups, k.ecdsaCurve) {
				_, _ = conn.Write(alert)
				return
			}
			suite = suiteECDHEECDSA
		case k.rsa && offers(ecdheRSASuites):
			suite = suiteECDHE
		default:
			_, _ = conn.Write(alert)
			return
		}
		sh, ske = serverHello12("tls1.2", suite), ecdheSKE(groups[i], k.scheme)
	case offers(dheSuites) && k.dhBits > 0:
		sh, ske = serverHello12("tls1.2", suiteDHE), dheSKE(k.dhBits, k.scheme)
	default:
		_, _ = conn.Write(alert)
		return
	}
	var flight []byte
	flight = append(flight, handshakeMsg(HANDSHAKE_TYPE_ServerHello, sh)...)
	flight = append(flight, handshakeMsg(HANDSHAKE_TYPE_ServerKeyExchange, ske)...)
	flight = append(flight, handshakeMsg(HANDSHAKE_TYPE_ServerHelloDone, nil)...)
	_, _ = conn.Write(records(flight, 1<<14))
}

func TestProbeKeyExchange12(t *testing.T) {
	t.Run("curves, DH prime and scheme", func(t *testing.T) {
		// Synthetic: an RSA endpoint accepting x25519 and secp256r1 with a
		// 2048-bit DH prime.
		port := kexServer{curves: []string{"\x00\x1d", "\x00\x17"}, rsa: true, dhBits: 2048, scheme: "\x08\x04"}.start(t)
		s := New("tcp", "", "127.0.0.1", port)
		s.probeKeyExchange12()
		assert.Equal(t, map[string]bool{
			"x25519": true, "secp256r1": true, "secp384r1": false, "secp521r1": false, "x448": false,
		}, s.Findings.TLS12Groups)
		assert.Equal(t, 2048, s.Findings.DHParameterBits)
		assert.Equal(t, "rsa_pss_rsae_sha256", s.Findings.TLS12SignatureScheme)
		assert.Empty(t, s.Findings.Errors)
	})

	t.Run("no DHE", func(t *testing.T) {
		// Synthetic: a modern endpoint without DHE suites.
		port := kexServer{curves: []string{"\x00\x18"}, ecdsaCurve: "\x00\x18", scheme: "\x05\x03"}.start(t)
		s := New("tcp", "", "127.0.0.1", port)
		s.probeKeyExchange12()
		assert.Equal(t, 0, s.Findings.DHParameterBits)
		assert.True(t, s.Findings.TLS12Groups["secp384r1"])
		assert.Equal(t, "ecdsa_secp384r1_sha384", s.Findings.TLS12SignatureScheme)
	})

	t.Run("ECDSA and RSA certificates", func(t *testing.T) {
		// Measured: github.com:443, 2026-12-09, with openssl s_client 4.1.1
		// -tls1_2. -groups X25519 failed with handshake_failure, while
		// -cipher ECDHE-RSA-AES128-GCM-SHA256 -groups X25519 negotiated
		// X25519: the server picks its P-256 ECDSA certificate whenever ECDSA
		// suites are offered and then needs P-256 in supported_groups. With
		// RSA suites it refused P-384 and X448.
		port := kexServer{curves: []string{"\x00\x1d", "\x00\x17"}, rsa: true, ecdsaCurve: "\x00\x17", scheme: "\x04\x03"}.start(t)
		s := New("tcp", "", "127.0.0.1", port)
		s.probeKeyExchange12()
		assert.Equal(t, map[string]bool{
			"x25519": true, "secp256r1": true, "secp384r1": false, "secp521r1": false, "x448": false,
		}, s.Findings.TLS12Groups)
	})

	t.Run("ECDSA certificate only", func(t *testing.T) {
		// Synthetic: a P-256 ECDSA-only endpoint accepts x25519 once P-256 is
		// offered after it.
		port := kexServer{curves: []string{"\x00\x1d", "\x00\x17"}, ecdsaCurve: "\x00\x17", scheme: "\x04\x03"}.start(t)
		s := New("tcp", "", "127.0.0.1", port)
		s.probeKeyExchange12()
		assert.True(t, s.Findings.TLS12Groups["x25519"])
		assert.True(t, s.Findings.TLS12Groups["secp256r1"])
		// the server answered the last secp384r1 offer with P-256, so whether
		// it accepts secp384r1 is unknown
		_, known := s.Findings.TLS12Groups["secp384r1"]
		assert.False(t, known)
		assert.Equal(t, "ecdsa_secp256r1_sha256", s.Findings.TLS12SignatureScheme)
	})

	t.Run("unreachable is unknown", func(t *testing.T) {
		// Synthetic: probes that cannot connect record nothing.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := ln.Addr().(*net.TCPAddr).Port
		require.NoError(t, ln.Close())
		s := New("tcp", "", "127.0.0.1", port)
		s.probeKeyExchange12()
		assert.Empty(t, s.Findings.TLS12Groups)
		assert.Equal(t, 0, s.Findings.DHParameterBits)
		assert.Len(t, s.Findings.Errors, len(tls12Curves)+2)
	})
}
