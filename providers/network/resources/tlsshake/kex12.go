// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tlsshake

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/utils/multierr"
)

// tls12Curves are the elliptic curves a TLS 1.2 key exchange probe offers one
// at a time, in the order the signature scheme is taken from.
var tls12Curves = []string{
	"\x00\x1d", // x25519
	"\x00\x17", // secp256r1
	"\x00\x18", // secp384r1
	"\x00\x19", // secp521r1
	"\x00\x1e", // x448
}

// ecdsaCurves are the curves an ECDSA certificate can use in TLS 1.2.
var ecdsaCurves = []string{"\x00\x17", "\x00\x18", "\x00\x19"}

// SIGNATURE_SCHEMES names TLS SignatureScheme code points (RFC 8446 4.2.3,
// and the TLS 1.2 hash/signature pairs of RFC 5246 7.4.1.4.1 that share the
// registry).
// https://www.iana.org/assignments/tls-parameters#tls-signaturescheme
var SIGNATURE_SCHEMES = map[string]string{
	"\x02\x01": "rsa_pkcs1_sha1",
	"\x02\x02": "dsa_sha1",
	"\x02\x03": "ecdsa_sha1",
	"\x03\x01": "rsa_pkcs1_sha224",
	"\x03\x02": "dsa_sha224",
	"\x03\x03": "ecdsa_sha224",
	"\x04\x01": "rsa_pkcs1_sha256",
	"\x04\x02": "dsa_sha256",
	"\x04\x03": "ecdsa_secp256r1_sha256",
	"\x05\x01": "rsa_pkcs1_sha384",
	"\x05\x02": "dsa_sha384",
	"\x05\x03": "ecdsa_secp384r1_sha384",
	"\x06\x01": "rsa_pkcs1_sha512",
	"\x06\x02": "dsa_sha512",
	"\x06\x03": "ecdsa_secp521r1_sha512",
	"\x08\x04": "rsa_pss_rsae_sha256",
	"\x08\x05": "rsa_pss_rsae_sha384",
	"\x08\x06": "rsa_pss_rsae_sha512",
	"\x08\x07": "ed25519",
	"\x08\x08": "ed448",
	"\x08\x09": "rsa_pss_pss_sha256",
	"\x08\x0a": "rsa_pss_pss_sha384",
	"\x08\x0b": "rsa_pss_pss_sha512",
	"\x08\x1a": "ecdsa_brainpoolP256r1tls13_sha256",
	"\x08\x1b": "ecdsa_brainpoolP384r1tls13_sha384",
	"\x08\x1c": "ecdsa_brainpoolP512r1tls13_sha512",
	"\x09\x04": "mldsa44",
	"\x09\x05": "mldsa65",
	"\x09\x06": "mldsa87",
}

// signatureSchemeName names a 2-byte signature scheme, or gives its hex ID.
func signatureSchemeName(id string) string {
	if name, ok := SIGNATURE_SCHEMES[id]; ok {
		return name
	}
	return "0x" + hex.EncodeToString([]byte(id))
}

// groupName names a 2-byte group ID, or gives its hex ID.
func groupName(id string) string {
	if name, ok := NAMED_GROUPS[id]; ok {
		return name
	}
	return "0x" + hex.EncodeToString([]byte(id))
}

// suiteIDs returns, sorted, the IDs of the TLS 1.0-1.2 cipher suites whose
// name starts with one of the prefixes.
func suiteIDs(prefixes ...string) []string {
	var res []string
	for _, table := range []map[string]string{TLS10_CIPHERS, TLS_CIPHERS} {
		for id, name := range table {
			for _, p := range prefixes {
				if strings.HasPrefix(name, p) {
					res = append(res, id)
					break
				}
			}
		}
	}
	sort.Strings(res)
	return res
}

// The suites of the TLS 1.2 key exchange probes. Both are signed key
// exchanges: anonymous and PSK suites carry no signature in their
// ServerKeyExchange, and static (EC)DH suites send none at all.
var (
	ecdheRSASuites   = suiteIDs("TLS_ECDHE_RSA_")
	ecdheECDSASuites = suiteIDs("TLS_ECDHE_ECDSA_")
	dheSuites        = suiteIDs("TLS_DHE_RSA_", "TLS_DHE_DSS_")
)

// serverKeyExchange is what a TLS 1.2 probe read from the server.
type serverKeyExchange struct {
	// refused is true when the server answered the offer with an alert or
	// closed the connection, so it accepts none of it.
	refused bool
	// curve is the 2-byte ID of the named curve of an ECDHE exchange.
	curve string
	// dhBits is the size of the prime of a DHE exchange.
	dhBits int
	// scheme is the 2-byte signature scheme the server signed the exchange
	// with. Empty when the server negotiated a version before TLS 1.2, which
	// has no such field.
	scheme string
}

// probeKeyExchange12 reads the ServerKeyExchange of TLS 1.2 handshakes: one
// with ECDHE_RSA suites and every curve offered, one or two per elliptic curve
// with only ECDHE suites and that curve offered, and one with only DHE suites. In TLS 1.2 that message is plaintext and names the
// curve or carries the DH prime, and the signature scheme of the server's
// signature over it. A probe that fails, such as on a timeout, leaves its
// curve unrecorded and never fails the scan.
func (s *Tester) probeKeyExchange12() {
	// Whether the server has an RSA certificate decides how a curve is
	// offered, see probeCurve12.
	rsa, err := s.probeServerKeyExchange(ecdheRSASuites, tls12Curves)
	if err != nil {
		s.addError("failed to probe TLS 1.2 ECDHE_RSA key exchange: " + err.Error())
	}
	hasRSA := err == nil && !rsa.refused

	curves := make([]*serverKeyExchange, len(tls12Curves))
	var dhe *serverKeyExchange

	var workers sync.WaitGroup
	limit := make(chan struct{}, groupProbeConcurrency)
	for i, curve := range tls12Curves {
		workers.Go(func() {
			limit <- struct{}{}
			defer func() { <-limit }()
			curves[i] = s.probeCurve12(curve, hasRSA)
		})
	}
	workers.Go(func() {
		limit <- struct{}{}
		defer func() { <-limit }()
		ske, err := s.probeServerKeyExchange(dheSuites, nil)
		if err != nil {
			s.addError("failed to probe TLS 1.2 DHE key exchange: " + err.Error())
			return
		}
		dhe = ske
	})
	workers.Wait()

	s.sync.Lock()
	defer s.sync.Unlock()
	if s.Findings.TLS12Groups == nil {
		s.Findings.TLS12Groups = map[string]bool{}
	}
	for i, ske := range curves {
		if ske == nil {
			continue
		}
		name := groupName(tls12Curves[i])
		accepted := ske.curve == tls12Curves[i]
		s.Findings.TLS12Groups[name] = accepted
		if accepted && s.Findings.TLS12SignatureScheme == "" && ske.scheme != "" {
			s.Findings.TLS12SignatureScheme = signatureSchemeName(ske.scheme)
		}
	}
	if dhe != nil && dhe.dhBits > 0 {
		s.Findings.DHParameterBits = dhe.dhBits
		if s.Findings.TLS12SignatureScheme == "" && dhe.scheme != "" {
			s.Findings.TLS12SignatureScheme = signatureSchemeName(dhe.scheme)
		}
	}
}

// probeCurve12 offers ECDHE suites with only the curve in supported_groups.
// A server with an RSA certificate is offered ECDHE_RSA suites, which take any
// curve. Otherwise it is offered ECDHE_ECDSA suites, and in TLS 1.2 the curve
// of an ECDSA certificate must be in supported_groups too (RFC 8422 5.1.1). So
// a curve such a server refuses alone is offered again with the ECDSA
// certificate curves listed after it, and counts as accepted only if the
// server picks it. Returns nil when support is unknown: a probe failed, or the
// server picked a certificate curve over it.
func (s *Tester) probeCurve12(curve string, hasRSA bool) *serverKeyExchange {
	attempts := [][]string{{curve}}
	suites := ecdheRSASuites
	if !hasRSA {
		suites = ecdheECDSASuites
		withCertCurves := []string{curve}
		for _, c := range ecdsaCurves {
			if c != curve {
				withCertCurves = append(withCertCurves, c)
			}
		}
		attempts = append(attempts, withCertCurves)
	}

	var ske *serverKeyExchange
	for _, groups := range attempts {
		var err error
		ske, err = s.probeServerKeyExchange(suites, groups)
		if err != nil {
			s.addError("failed to probe TLS 1.2 key exchange group " + groupName(curve) + ": " + err.Error())
			return nil
		}
		if ske.curve == curve {
			return ske
		}
		if !ske.refused {
			// the server picked another of the offered curves
			return nil
		}
	}
	return ske
}

// probeServerKeyExchange runs one TLS 1.2 handshake offering the suites, and
// the groups in supported_groups (nil offers the default list), and reads the
// server's answer up to ServerHelloDone.
func (s *Tester) probeServerKeyExchange(suites []string, groups []string) (*serverKeyExchange, error) {
	conn, err := net.DialTimeout(s.proto, s.target, probeDialTimeout)
	if err != nil {
		return nil, multierr.Wrap(err, "failed to connect to target")
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(probeResponseTimeout)); err != nil {
		return nil, err
	}

	hello, err := s.keyExchange12Hello(suites, groups)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(hello); err != nil {
		return nil, ErrFailedToWrite
	}
	return readServerKeyExchange(conn, suites)
}

// keyExchange12Hello builds the ClientHello of a TLS 1.2 key exchange probe.
func (s *Tester) keyExchange12Hello(suites []string, groups []string) ([]byte, error) {
	var ext bytes.Buffer
	if s.domainName != "" {
		writeExtension(&ext, EXTENSION_ServerName, sniMsg(s.domainName))
	}
	writeExtension(&ext, EXTENSION_SignatureAlgorithms, signatureAlgorithmsMsg("tls1.2"))
	writeExtension(&ext, EXTENSION_RenegotiationInfo, []byte("\x00"))
	// ec_point_formats: uncompressed
	writeExtension(&ext, "\x00\x0b", []byte("\x01\x00"))
	var list []byte
	if groups == nil {
		list = []byte("\x00\x1d\x00\x17\x00\x18\x00\x19")
	} else {
		list = []byte(strings.Join(groups, ""))
	}
	writeExtension(&ext, EXTENSION_SupportedGroups, append(int2bytes(len(list)), list...))

	return constructTLSHello("tls1.2", []byte(strings.Join(suites, "")), ext.Bytes())
}

// maxHandshakeBytes caps how much handshake data a key exchange probe reads
// before ServerHelloDone; certificate chains stay well below it.
const maxHandshakeBytes = 256 << 10

// readServerKeyExchange reads the server's records until ServerHelloDone and
// parses the ServerHello and ServerKeyExchange. Handshake messages may span
// records (a long certificate chain does), so they are reassembled first.
func readServerKeyExchange(conn io.Reader, offered []string) (*serverKeyExchange, error) {
	reader := bufio.NewReader(conn)
	header := make([]byte, 5)
	var buf []byte
	var suite string
	var tls12 bool
	res := &serverKeyExchange{}

	for {
		if _, err := io.ReadFull(reader, header); err != nil {
			if errors.Is(err, io.EOF) || strings.Contains(err.Error(), "connection reset by peer") {
				if suite == "" {
					// closed before a ServerHello: the offer is refused
					res.refused = true
					return res, nil
				}
				return nil, errors.New("connection closed before ServerHelloDone")
			}
			if strings.Contains(err.Error(), "i/o timeout") {
				return nil, ErrTimeout
			}
			return nil, err
		}
		n := bytes2int(header[3:5])
		if n == 0 || n > 1<<14+2048 {
			return nil, errors.New("malformed TLS record length")
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(reader, body); err != nil {
			return nil, ErrFailedToTlsResponse
		}

		switch header[0] {
		case CONTENT_TYPE_Alert:
			if suite == "" {
				res.refused = true
				return res, nil
			}
			return nil, errors.New("alert after ServerHello")
		case CONTENT_TYPE_Handshake:
		default:
			return nil, errors.New("unexpected TLS record type 0x" + hex.EncodeToString(header[0:1]))
		}

		buf = append(buf, body...)
		if len(buf) > maxHandshakeBytes {
			return nil, errors.New("handshake exceeds " + strconv.Itoa(maxHandshakeBytes) + " bytes")
		}

		for len(buf) >= 4 {
			typ := buf[0]
			l := bytes3int(buf[1:4])
			if len(buf) < 4+l {
				break
			}
			msg := buf[4 : 4+l]
			buf = buf[4+l:]

			switch typ {
			case HANDSHAKE_TYPE_ServerHello:
				var err error
				suite, tls12, err = parseServerHello12(msg)
				if err != nil {
					return nil, err
				}
				if !slices.Contains(offered, suite) {
					return nil, errors.New("the server negotiated cipher suite 0x" + hex.EncodeToString([]byte(suite)) + " that was not offered")
				}
			case HANDSHAKE_TYPE_ServerKeyExchange:
				if suite == "" {
					return nil, errors.New("ServerKeyExchange before ServerHello")
				}
				if err := parseServerKeyExchange(msg, isECDHE(suite), tls12, res); err != nil {
					return nil, err
				}
			case HANDSHAKE_TYPE_ServerHelloDone:
				if suite == "" {
					return nil, errors.New("ServerHelloDone before ServerHello")
				}
				return res, nil
			}
		}
	}
}

// isECDHE reports whether a TLS 1.2 suite ID is an ECDHE suite.
func isECDHE(suite string) bool {
	name := ALL_CIPHERS[suite]
	return strings.HasPrefix(name, "TLS_ECDHE_")
}

// parseServerHello12 returns the cipher suite of a ServerHello body and
// whether it negotiated TLS 1.2.
func parseServerHello12(data []byte) (string, bool, error) {
	// version(2) + random(32) + session ID length(1)
	if len(data) < 35 {
		return "", false, errors.New("malformed ServerHello (too short)")
	}
	idx := 35 + int(data[34])
	if idx+2 > len(data) {
		return "", false, errors.New("malformed ServerHello (truncated before cipher suite)")
	}
	return string(data[idx : idx+2]), string(data[0:2]) == VERSIONS["tls1.2"], nil
}

// parseServerKeyExchange parses an ECDHE (RFC 8422 5.4) or DHE (RFC 5246
// 7.4.3) ServerKeyExchange body into res. Only TLS 1.2 carries the signature
// scheme before the signature.
func parseServerKeyExchange(data []byte, ecdhe bool, tls12 bool, res *serverKeyExchange) error {
	idx := 0
	if ecdhe {
		// curve_type(1) + named_curve(2) + point length(1)
		if len(data) < 4 {
			return errors.New("malformed ECDHE ServerKeyExchange (too short)")
		}
		if data[0] != 3 {
			return errors.New("ECDHE ServerKeyExchange without a named curve")
		}
		res.curve = string(data[1:3])
		idx = 4 + int(data[3])
	} else {
		// dh_p, dh_g and dh_Ys, each with a 2-byte length
		for i := range 3 {
			if idx+2 > len(data) {
				return errors.New("malformed DHE ServerKeyExchange (truncated)")
			}
			l := bytes2int(data[idx : idx+2])
			idx += 2
			if idx+l > len(data) {
				return errors.New("malformed DHE ServerKeyExchange (truncated)")
			}
			if i == 0 {
				res.dhBits = new(big.Int).SetBytes(data[idx : idx+l]).BitLen()
			}
			idx += l
		}
	}
	if !tls12 {
		return nil
	}
	if idx+2 > len(data) {
		return errors.New("malformed ServerKeyExchange (no signature)")
	}
	res.scheme = string(data[idx : idx+2])
	return nil
}
