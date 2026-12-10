// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tlsshake

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"hash"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/utils/multierr"
	"golang.org/x/crypto/chacha20poly1305"
)

// tls13SignatureSchemes are the schemes a TLS 1.3 server can sign its
// handshake with (RFC 8446 4.2.3, draft-ietf-tls-mldsa), which signature
// scheme probes offer one at a time. The rsa_pkcs1 schemes are left out: TLS
// 1.3 allows them only in certificates.
var tls13SignatureSchemes = []string{
	"\x04\x03", "\x05\x03", "\x06\x03", // ecdsa_secp256r1_sha256, ecdsa_secp384r1_sha384, ecdsa_secp521r1_sha512
	"\x08\x04", "\x08\x05", "\x08\x06", // rsa_pss_rsae_sha256, _sha384, _sha512
	"\x08\x09", "\x08\x0a", "\x08\x0b", // rsa_pss_pss_sha256, _sha384, _sha512
	"\x08\x07", "\x08\x08", // ed25519, ed448
	"\x09\x04", "\x09\x05", "\x09\x06", // mldsa44, mldsa65, mldsa87
}

// probeSignatureSchemes offers each TLS 1.3 signature scheme on its own in
// signature_algorithms and reads the scheme of the server's CertificateVerify.
// That message is encrypted, so the probe runs the TLS 1.3 handshake key
// schedule far enough to decrypt it. Some servers send their ServerHello
// before they pick a certificate and refuse only afterwards, so a ServerHello
// alone proves nothing. A probe that fails, or that the server answers with a
// HelloRetryRequest, leaves the scheme unrecorded and never fails the scan.
func (s *Tester) probeSignatureSchemes() {
	var workers sync.WaitGroup
	limit := make(chan struct{}, groupProbeConcurrency)
	for _, id := range tls13SignatureSchemes {
		workers.Go(func() {
			limit <- struct{}{}
			defer func() { <-limit }()
			s.probeSignatureScheme(id)
		})
	}
	workers.Wait()
}

func (s *Tester) probeSignatureScheme(id string) {
	name := signatureSchemeName(id)
	signed, err := s.certificateVerifyScheme(id)
	if err != nil {
		if !errors.Is(err, errHelloRetry) {
			s.addError("failed to probe signature scheme " + name + ": " + err.Error())
		}
		return
	}
	s.sync.Lock()
	s.Findings.SignatureSchemes[name] = signed == id
	s.sync.Unlock()
}

var errHelloRetry = errors.New("the server asked for another key share")

// certificateVerifyScheme runs a TLS 1.3 handshake offering only the scheme
// and returns the scheme of the server's CertificateVerify, or "" when the
// server refused with an alert or closed the connection.
func (s *Tester) certificateVerifyScheme(scheme string) (string, error) {
	conn, err := net.DialTimeout(s.proto, s.target, probeDialTimeout)
	if err != nil {
		return "", multierr.Wrap(err, "failed to connect to target")
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(probeResponseTimeout)); err != nil {
		return "", err
	}

	hello, keys, err := s.signatureHello(scheme)
	if err != nil {
		return "", err
	}
	if _, err := conn.Write(hello); err != nil {
		return "", ErrFailedToWrite
	}
	// the transcript holds handshake messages without their record header
	return readCertificateVerify(conn, hello[5:], keys)
}

// handshakeKeys are the client's key shares, by 2-byte group ID.
type handshakeKeys map[string]*ecdh.PrivateKey

// signatureHello builds the ClientHello of a signature scheme probe: the
// three TLS 1.3 AEAD suites, x25519 and secp256r1 with a fresh key share
// each, and only the probed scheme in signature_algorithms. No other group is
// listed: a server that prefers one, such as OpenSSL 3.5 with
// X25519MLKEM768, would answer with a HelloRetryRequest.
func (s *Tester) signatureHello(scheme string) ([]byte, handshakeKeys, error) {
	keys := handshakeKeys{}
	var shares bytes.Buffer
	for _, g := range []struct {
		id    string
		curve ecdh.Curve
	}{{"\x00\x1d", ecdh.X25519()}, {"\x00\x17", ecdh.P256()}} {
		key, err := g.curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		keys[g.id] = key
		pub := key.PublicKey().Bytes()
		shares.WriteString(g.id)
		shares.Write(int2bytes(len(pub)))
		shares.Write(pub)
	}

	var ext bytes.Buffer
	if s.domainName != "" {
		writeExtension(&ext, EXTENSION_ServerName, sniMsg(s.domainName))
	}
	writeExtension(&ext, EXTENSION_SignatureAlgorithms, append(int2bytes(2), scheme...))
	writeExtension(&ext, EXTENSION_SupportedVersions, []byte("\x02\x03\x04"))
	writeExtension(&ext, EXTENSION_SupportedGroups, []byte("\x00\x04\x00\x1d\x00\x17"))
	writeExtension(&ext, EXTENSION_KeyShare, append(int2bytes(shares.Len()), shares.Bytes()...))

	// legacy_version is TLS 1.2 (RFC 8446 4.1.2); supported_versions offers 1.3
	hello, err := constructTLSHello("tls1.2", []byte("\x13\x01\x13\x02\x13\x03"), ext.Bytes())
	return hello, keys, err
}

// tls13Suite describes a TLS 1.3 cipher suite for the handshake key schedule.
type tls13Suite struct {
	hash   func() hash.Hash
	keyLen int
	aead   func(key []byte) (cipher.AEAD, error)
}

func aesGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

var tls13Suites = map[string]tls13Suite{
	"\x13\x01": {sha256.New, 16, aesGCM},
	"\x13\x02": {sha512.New384, 32, aesGCM},
	"\x13\x03": {sha256.New, 32, chacha20poly1305.New},
}

// hkdfExpandLabel is HKDF-Expand-Label of RFC 8446 7.1.
func hkdfExpandLabel(h func() hash.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full)+len(context))
	info = append(info, int2bytes(length)...)
	info = append(info, byte(len(full)))
	info = append(info, full...)
	info = append(info, byte(len(context)))
	info = append(info, context...)
	return hkdf.Expand(h, secret, string(info), length)
}

// serverHandshakeKey derives the server handshake traffic key and IV (RFC 8446
// 7.1 and 7.3) from the (EC)DHE shared secret and the transcript hash of
// ClientHello and ServerHello.
func serverHandshakeKey(suite tls13Suite, shared []byte, transcript []byte) (cipher.AEAD, []byte, error) {
	h := suite.hash
	size := h().Size()
	early, err := hkdf.Extract(h, make([]byte, size), make([]byte, size))
	if err != nil {
		return nil, nil, err
	}
	empty := h().Sum(nil)
	derived, err := hkdfExpandLabel(h, early, "derived", empty, size)
	if err != nil {
		return nil, nil, err
	}
	handshake, err := hkdf.Extract(h, shared, derived)
	if err != nil {
		return nil, nil, err
	}
	th := h()
	th.Write(transcript)
	traffic, err := hkdfExpandLabel(h, handshake, "s hs traffic", th.Sum(nil), size)
	if err != nil {
		return nil, nil, err
	}
	key, err := hkdfExpandLabel(h, traffic, "key", nil, suite.keyLen)
	if err != nil {
		return nil, nil, err
	}
	iv, err := hkdfExpandLabel(h, traffic, "iv", nil, 12)
	if err != nil {
		return nil, nil, err
	}
	aead, err := suite.aead(key)
	return aead, iv, err
}

// serverHello13 holds what a signature scheme probe needs from a TLS 1.3
// ServerHello.
type serverHello13 struct {
	suite    string
	group    string
	keyShare []byte
	retry    bool
}

// parseServerHello13 reads the cipher suite and the key share of a TLS 1.3
// ServerHello body.
func parseServerHello13(data []byte) (*serverHello13, error) {
	if len(data) < 35 {
		return nil, errors.New("malformed ServerHello (too short)")
	}
	res := &serverHello13{retry: bytes.Equal(data[2:34], helloRetryRequestRandom)}
	idx := 35 + int(data[34])
	if idx+5 > len(data) {
		return nil, errors.New("malformed ServerHello (truncated before extensions)")
	}
	res.suite = string(data[idx : idx+2])
	idx += 3
	end := idx + 2 + bytes2int(data[idx:idx+2])
	idx += 2
	if end > len(data) {
		return nil, errors.New("malformed ServerHello (extensions run past the message)")
	}
	tls13 := false
	for idx+4 <= end {
		typ := string(data[idx : idx+2])
		l := bytes2int(data[idx+2 : idx+4])
		idx += 4
		if idx+l > end {
			return nil, errors.New("malformed ServerHello (extension runs past the message)")
		}
		body := data[idx : idx+l]
		idx += l
		switch typ {
		case EXTENSION_SupportedVersions:
			tls13 = string(body) == VERSIONS["tls1.3"]
		case EXTENSION_KeyShare:
			if len(body) < 2 {
				return nil, errors.New("malformed ServerHello key_share")
			}
			res.group = string(body[0:2])
			if !res.retry {
				if len(body) < 4 || 4+bytes2int(body[2:4]) > len(body) {
					return nil, errors.New("malformed ServerHello key_share")
				}
				res.keyShare = body[4 : 4+bytes2int(body[2:4])]
			}
		}
	}
	if !tls13 {
		return nil, errors.New("the server did not negotiate TLS 1.3")
	}
	return res, nil
}

// maxSignatureProbeBytes caps how much a signature scheme probe reads before
// the CertificateVerify; certificate chains stay well below it.
const maxSignatureProbeBytes = 256 << 10

// readCertificateVerify reads the server's flight, decrypts it with the
// handshake key derived from the client's key share, and returns the scheme
// of the CertificateVerify. "" means the server refused the offer.
func readCertificateVerify(conn io.Reader, clientHello []byte, keys handshakeKeys) (string, error) {
	reader := bufio.NewReader(conn)
	header := make([]byte, 5)
	var plain []byte // handshake bytes not yet parsed
	var hello *serverHello13
	var aead cipher.AEAD
	var iv []byte
	var seq uint64
	var read int

	for {
		if _, err := io.ReadFull(reader, header); err != nil {
			if errors.Is(err, io.EOF) || strings.Contains(err.Error(), "connection reset by peer") {
				if hello == nil {
					return "", nil
				}
				return "", errors.New("connection closed before CertificateVerify")
			}
			if strings.Contains(err.Error(), "i/o timeout") {
				return "", ErrTimeout
			}
			return "", err
		}
		n := bytes2int(header[3:5])
		read += n
		if n == 0 || n > 1<<14+256 || read > maxSignatureProbeBytes {
			return "", errors.New("malformed TLS record length")
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(reader, body); err != nil {
			return "", ErrFailedToTlsResponse
		}

		switch header[0] {
		case CONTENT_TYPE_Alert:
			// a plaintext alert refuses the offer
			return "", nil
		case CONTENT_TYPE_ChangeCipherSpec:
			continue
		case CONTENT_TYPE_Handshake:
			if hello != nil {
				return "", errors.New("plaintext handshake record after ServerHello")
			}
			plain = append(plain, body...)
		case CONTENT_TYPE_Application:
			if aead == nil {
				return "", errors.New("encrypted record before ServerHello")
			}
			nonce := make([]byte, len(iv))
			copy(nonce, iv)
			for i := range 8 {
				nonce[len(nonce)-1-i] ^= byte(seq >> (8 * i))
			}
			seq++
			inner, err := aead.Open(nil, nonce, body, header)
			if err != nil {
				return "", multierr.Wrap(err, "failed to decrypt the server's handshake")
			}
			// strip the zero padding; the last nonzero byte is the content type
			i := len(inner) - 1
			for i >= 0 && inner[i] == 0 {
				i--
			}
			if i < 0 {
				return "", errors.New("encrypted record without a content type")
			}
			switch inner[i] {
			case CONTENT_TYPE_Alert:
				// refused after the ServerHello
				return "", nil
			case CONTENT_TYPE_Handshake:
				plain = append(plain, inner[:i]...)
			default:
				return "", errors.New("unexpected encrypted record before CertificateVerify")
			}
		default:
			return "", errors.New("unexpected TLS record type")
		}

		for len(plain) >= 4 {
			l := bytes3int(plain[1:4])
			if len(plain) < 4+l {
				break
			}
			typ, msg := plain[0], plain[:4+l]
			plain = plain[4+l:]

			if hello == nil {
				if typ != HANDSHAKE_TYPE_ServerHello {
					return "", errors.New("expected a ServerHello")
				}
				var err error
				if hello, err = parseServerHello13(msg[4:]); err != nil {
					return "", err
				}
				if hello.retry {
					return "", errHelloRetry
				}
				aead, iv, err = handshakeCipher(hello, keys, append(clientHello[:len(clientHello):len(clientHello)], msg...))
				if err != nil {
					return "", err
				}
				if len(plain) != 0 {
					return "", errors.New("plaintext handshake data after ServerHello")
				}
				continue
			}
			if typ == HANDSHAKE_TYPE_CertificateVerify {
				if l < 2 {
					return "", errors.New("malformed CertificateVerify")
				}
				return string(msg[4:6]), nil
			}
		}
	}
}

// handshakeCipher derives the server handshake cipher for the suite and key
// share the ServerHello chose.
func handshakeCipher(hello *serverHello13, keys handshakeKeys, transcript []byte) (cipher.AEAD, []byte, error) {
	suite, ok := tls13Suites[hello.suite]
	if !ok {
		return nil, nil, errors.New("the server chose a cipher suite that was not offered")
	}
	key, ok := keys[hello.group]
	if !ok {
		return nil, nil, errors.New("the server chose a group that was not offered")
	}
	peer, err := key.Curve().NewPublicKey(hello.keyShare)
	if err != nil {
		return nil, nil, multierr.Wrap(err, "invalid server key share")
	}
	shared, err := key.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	return serverHandshakeKey(suite, shared, transcript)
}
