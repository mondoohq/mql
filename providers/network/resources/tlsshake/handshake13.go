// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tlsshake

import (
	"bytes"
	"crypto"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"net"
	"slices"

	"github.com/cockroachdb/errors"
	"golang.org/x/crypto/cryptobyte"
)

// Handshake13 is what a TLS 1.3 server presents to a client that accepts
// ML-DSA certificates.
type Handshake13 struct {
	// Certificates is the chain of the server's Certificate message, leaf first.
	Certificates []*x509.Certificate
	// Group is the named group of the key exchange.
	Group uint16
	// CipherSuite is the cipher suite the server selected.
	CipherSuite uint16
	// SignatureScheme is the scheme of the server's CertificateVerify.
	SignatureScheme uint16
}

const (
	groupSecp256r1          uint16 = 0x0017
	groupSecp384r1          uint16 = 0x0018
	groupX25519             uint16 = 0x001d
	groupMLKEM768           uint16 = 0x0201
	groupMLKEM1024          uint16 = 0x0202
	groupSecP256r1MLKEM768  uint16 = 0x11eb
	groupX25519MLKEM768     uint16 = 0x11ec
	groupSecP384r1MLKEM1024 uint16 = 0x11ed

	// msgMessageHash is the synthetic message that replaces the first
	// ClientHello in the transcript after a HelloRetryRequest.
	msgMessageHash byte = 254
	// handshakeTypeEncryptedExtensions is the first encrypted message of a
	// TLS 1.3 server (RFC 8446, section 4.3.1).
	handshakeTypeEncryptedExtensions byte = 8

	extServerName          uint16 = 0
	extSupportedGroups     uint16 = 10
	extSignatureAlgorithms uint16 = 13
	extSupportedVersions   uint16 = 43
	extCookie              uint16 = 44
	extKeyShare            uint16 = 51

	// A TLS 1.3 record carries at most 2^14 bytes of plaintext and 256 bytes
	// of overhead (RFC 8446, section 5.2).
	maxRecordPayload = 16384 + 256
	// maxHandshake13Bytes bounds the handshake messages this client buffers.
	// A chain of ML-DSA-87 certificates is about 30 KiB.
	maxHandshake13Bytes = 1 << 20
)

// handshake13Groups are the groups ReadHandshake13 offers, in order of
// preference. The first two get a key share in the first ClientHello; the
// others are sent after a HelloRetryRequest. MLKEM512 is missing because
// crypto/mlkem does not implement it.
var handshake13Groups = []uint16{
	groupX25519MLKEM768, groupX25519,
	groupSecP256r1MLKEM768, groupSecP384r1MLKEM1024,
	groupMLKEM1024, groupMLKEM768,
	groupSecp256r1, groupSecp384r1,
}

// handshake13SignatureSchemes is the signature_algorithms extension of
// ReadHandshake13: mldsa65, mldsa44, mldsa87, ecdsa_secp256r1_sha256,
// ecdsa_secp384r1_sha384, ecdsa_secp521r1_sha512, ed25519, rsa_pss_rsae_sha256
// to _sha512 and rsa_pss_pss_sha256 to _sha512, which it can verify in a
// CertificateVerify, followed by rsa_pkcs1_sha256 to _sha512 and
// rsa_pkcs1_sha1, which only the signatures inside a certificate chain may
// use. The ML-DSA schemes come first so that a server with a classical and an
// ML-DSA certificate presents the ML-DSA one.
var handshake13SignatureSchemes = []uint16{
	0x0905, 0x0904, 0x0906,
	0x0403, 0x0503, 0x0603,
	0x0807,
	0x0804, 0x0805, 0x0806,
	0x0809, 0x080a, 0x080b,
	0x0401, 0x0501, 0x0601, 0x0201,
}

// ReadHandshake13 performs a TLS 1.3 handshake on conn up to the server's
// CertificateVerify and returns the certificates and parameters the server
// chose. It does not complete the handshake, and the caller closes conn.
//
// crypto/tls cannot be used for this. Go 1.27 leaves ML-DSA out of its
// signature_algorithms_cert extension, so a server whose certificate chain is
// signed with ML-DSA either refuses it or presents a classical certificate
// instead. This client sends no signature_algorithms_cert, which makes its
// signature_algorithms, with ML-DSA first, apply to the chain as well
// (RFC 8446, section 4.2.3).
//
// The signature of the CertificateVerify is checked against the leaf
// certificate, so the server holds the key of the certificate it presents.
// The chain is not validated. The caller sets a deadline on conn.
func ReadHandshake13(conn net.Conn, serverName string) (*Handshake13, error) {
	c := &client13{conn: conn}
	return c.handshake(serverName)
}

type client13 struct {
	conn net.Conn
	// transcript holds the handshake messages hashed so far. The hash function
	// is only known once the server has selected a cipher suite.
	transcript bytes.Buffer
	// plain holds handshake bytes read from unencrypted records.
	plain bytes.Buffer
}

type helloReply13 struct {
	raw         []byte
	retry       bool
	cipherSuite uint16
	group       uint16
	keyShare    []byte
	cookie      []byte
}

// keyExchange13 is the client side of one named group.
type keyExchange13 struct {
	group uint16
	share []byte
	// serverShareSize is the length of the server's key share.
	serverShareSize int
	secret          func(serverShare []byte) ([]byte, error)
}

func newKeyExchange13(group uint16) (*keyExchange13, error) {
	ecdhExchange := func(curve ecdh.Curve) (*keyExchange13, error) {
		key, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return &keyExchange13{
			group:           group,
			share:           key.PublicKey().Bytes(),
			serverShareSize: len(key.PublicKey().Bytes()),
			secret: func(serverShare []byte) ([]byte, error) {
				peer, err := curve.NewPublicKey(serverShare)
				if err != nil {
					return nil, err
				}
				return key.ECDH(peer)
			},
		}, nil
	}

	mlkem768Exchange := func() (*keyExchange13, error) {
		key, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, err
		}
		return &keyExchange13{
			group:           group,
			share:           key.EncapsulationKey().Bytes(),
			serverShareSize: mlkem.CiphertextSize768,
			secret:          key.Decapsulate,
		}, nil
	}
	mlkem1024Exchange := func() (*keyExchange13, error) {
		key, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		return &keyExchange13{
			group:           group,
			share:           key.EncapsulationKey().Bytes(),
			serverShareSize: mlkem.CiphertextSize1024,
			secret:          key.Decapsulate,
		}, nil
	}

	// The hybrid groups concatenate the shares and the secrets of both key
	// exchanges. The ML-KEM part comes first in X25519MLKEM768, the ECDH part
	// in the two NIST curve groups (draft-ietf-tls-ecdhe-mlkem, section 4).
	switch group {
	case groupX25519:
		return ecdhExchange(ecdh.X25519())
	case groupSecp256r1:
		return ecdhExchange(ecdh.P256())
	case groupSecp384r1:
		return ecdhExchange(ecdh.P384())
	case groupMLKEM768:
		return mlkem768Exchange()
	case groupMLKEM1024:
		return mlkem1024Exchange()
	case groupX25519MLKEM768:
		kem, err := mlkem768Exchange()
		if err != nil {
			return nil, err
		}
		x25519, err := ecdhExchange(ecdh.X25519())
		if err != nil {
			return nil, err
		}
		return hybridKeyExchange13(group, kem, x25519), nil
	case groupSecP256r1MLKEM768:
		p256, err := ecdhExchange(ecdh.P256())
		if err != nil {
			return nil, err
		}
		kem, err := mlkem768Exchange()
		if err != nil {
			return nil, err
		}
		return hybridKeyExchange13(group, p256, kem), nil
	case groupSecP384r1MLKEM1024:
		p384, err := ecdhExchange(ecdh.P384())
		if err != nil {
			return nil, err
		}
		kem, err := mlkem1024Exchange()
		if err != nil {
			return nil, err
		}
		return hybridKeyExchange13(group, p384, kem), nil
	}
	return nil, errors.Newf("unsupported key exchange group 0x%04x", group)
}

// hybridKeyExchange13 combines two key exchanges into one hybrid group, with
// the shares and the secrets of first before those of second.
func hybridKeyExchange13(group uint16, first, second *keyExchange13) *keyExchange13 {
	size := first.serverShareSize + second.serverShareSize
	return &keyExchange13{
		group:           group,
		share:           slices.Concat(first.share, second.share),
		serverShareSize: size,
		secret: func(serverShare []byte) ([]byte, error) {
			if len(serverShare) != size {
				return nil, errors.Newf("unexpected length of the key share for group 0x%04x", group)
			}
			firstSecret, err := first.secret(serverShare[:first.serverShareSize])
			if err != nil {
				return nil, err
			}
			secondSecret, err := second.secret(serverShare[first.serverShareSize:])
			if err != nil {
				return nil, err
			}
			return slices.Concat(firstSecret, secondSecret), nil
		},
	}
}

func (c *client13) handshake(serverName string) (*Handshake13, error) {
	random := make([]byte, 32)
	sessionID := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, random); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, sessionID); err != nil {
		return nil, err
	}

	exchanges := map[uint16]*keyExchange13{}
	var offered []*keyExchange13
	for _, group := range handshake13Groups[:2] {
		kx, err := newKeyExchange13(group)
		if err != nil {
			return nil, err
		}
		exchanges[group] = kx
		offered = append(offered, kx)
	}

	hello, err := clientHello13(random, sessionID, serverName, offered, nil)
	if err != nil {
		return nil, err
	}
	if err := c.writeHandshake(hello, 0x0301); err != nil {
		return nil, err
	}
	c.transcript.Write(hello)

	sh, err := c.readServerHello()
	if err != nil {
		return nil, err
	}
	suite, ok := tls13Suites[string(binary.BigEndian.AppendUint16(nil, sh.cipherSuite))]
	if !ok {
		return nil, errors.Newf("the server selected cipher suite 0x%04x, which was not offered", sh.cipherSuite)
	}

	if sh.retry {
		if _, sent := exchanges[sh.group]; sent {
			return nil, errors.New("the server sent a HelloRetryRequest for a group it already had a key share for")
		}
		kx, err := newKeyExchange13(sh.group)
		if err != nil {
			return nil, errors.Wrap(err, "the server sent a HelloRetryRequest")
		}
		exchanges[sh.group] = kx

		// After a HelloRetryRequest the first ClientHello is replaced in the
		// transcript by a message_hash message that holds its hash
		// (RFC 8446, section 4.4.1).
		h := suite.hash()
		h.Write(c.transcript.Bytes())
		c.transcript.Reset()
		c.transcript.Write([]byte{msgMessageHash, 0, 0, byte(h.Size())})
		c.transcript.Write(h.Sum(nil))
		c.transcript.Write(sh.raw)

		hello, err = clientHello13(random, sessionID, serverName, []*keyExchange13{kx}, sh.cookie)
		if err != nil {
			return nil, err
		}
		if err := c.writeHandshake(hello, 0x0303); err != nil {
			return nil, err
		}
		c.transcript.Write(hello)

		retryCipherSuite := sh.cipherSuite
		sh, err = c.readServerHello()
		if err != nil {
			return nil, err
		}
		if sh.retry {
			return nil, errors.New("the server sent a second HelloRetryRequest")
		}
		if sh.cipherSuite != retryCipherSuite {
			return nil, errors.New("the server changed the cipher suite after its HelloRetryRequest")
		}
	}
	c.transcript.Write(sh.raw)

	kx, offeredGroup := exchanges[sh.group]
	if !offeredGroup {
		return nil, errors.Newf("the server selected group 0x%04x, which was not offered", sh.group)
	}
	shared, err := kx.secret(sh.keyShare)
	if err != nil {
		return nil, errors.Wrap(err, "key exchange failed")
	}
	if c.plain.Len() != 0 {
		return nil, errors.New("unexpected unencrypted handshake data after the ServerHello")
	}

	aead, iv, err := serverHandshakeKey(suite, shared, c.transcript.Bytes())
	if err != nil {
		return nil, err
	}
	reader := &recordReader13{aead: aead, iv: iv}

	res := &Handshake13{Group: sh.group, CipherSuite: sh.cipherSuite}
	var encrypted bytes.Buffer
	for {
		typ, body, raw, ok := nextHandshakeMessage(&encrypted)
		if !ok {
			if err := c.readEncrypted(reader, &encrypted); err != nil {
				return nil, err
			}
			continue
		}

		switch typ {
		case handshakeTypeEncryptedExtensions, HANDSHAKE_TYPE_CertificateRequest:
			c.transcript.Write(raw)
		case HANDSHAKE_TYPE_Certificate:
			if res.Certificates != nil {
				return nil, errors.New("the server sent a second Certificate message")
			}
			res.Certificates, err = parseCertificate13(body)
			if err != nil {
				return nil, err
			}
			c.transcript.Write(raw)
		case HANDSHAKE_TYPE_CertificateVerify:
			if len(res.Certificates) == 0 {
				return nil, errors.New("the server sent a CertificateVerify without a certificate")
			}
			s := cryptobyte.String(body)
			var signature cryptobyte.String
			if !s.ReadUint16(&res.SignatureScheme) || !s.ReadUint16LengthPrefixed(&signature) || !s.Empty() {
				return nil, errors.New("malformed CertificateVerify")
			}
			h := suite.hash()
			h.Write(c.transcript.Bytes())
			if err := verifyCertificateVerify13(res.Certificates[0], res.SignatureScheme, signature, h.Sum(nil)); err != nil {
				return nil, err
			}
			return res, nil
		default:
			return nil, errors.Newf("unexpected handshake message of type %d", typ)
		}
	}
}

// clientHello13 returns a ClientHello handshake message that offers TLS 1.3
// only, with a key share for each of the given key exchanges.
func clientHello13(random, sessionID []byte, serverName string, shares []*keyExchange13, cookie []byte) ([]byte, error) {
	var b cryptobyte.Builder
	b.AddUint8(HANDSHAKE_TYPE_ClientHello)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(0x0303)
		b.AddBytes(random)
		b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sessionID) })
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes([]byte("\x13\x01\x13\x02\x13\x03"))
		})
		// The only compression method is null.
		b.AddUint8(1)
		b.AddUint8(0)

		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			extension := func(typ uint16, body func(b *cryptobyte.Builder)) {
				b.AddUint16(typ)
				b.AddUint16LengthPrefixed(body)
			}

			// An IP address is not a valid server name (RFC 6066, section 3).
			if serverName != "" && net.ParseIP(serverName) == nil {
				extension(extServerName, func(b *cryptobyte.Builder) {
					b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
						b.AddUint8(0) // host_name
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes([]byte(serverName)) })
					})
				})
			}
			extension(extSupportedVersions, func(b *cryptobyte.Builder) {
				b.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddUint16(0x0304) })
			})
			extension(extSupportedGroups, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, group := range handshake13Groups {
						b.AddUint16(group)
					}
				})
			})
			extension(extSignatureAlgorithms, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, scheme := range handshake13SignatureSchemes {
						b.AddUint16(scheme)
					}
				})
			})
			extension(extKeyShare, func(b *cryptobyte.Builder) {
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					for _, kx := range shares {
						b.AddUint16(kx.group)
						b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(kx.share) })
					}
				})
			})
			if cookie != nil {
				extension(extCookie, func(b *cryptobyte.Builder) { b.AddBytes(cookie) })
			}
		})
	})
	return b.Bytes()
}

func (c *client13) writeHandshake(msg []byte, recordVersion uint16) error {
	if len(msg) > 16384 {
		return errors.New("handshake message does not fit into one record")
	}
	record := make([]byte, 5, 5+len(msg))
	record[0] = CONTENT_TYPE_Handshake
	binary.BigEndian.PutUint16(record[1:], recordVersion)
	binary.BigEndian.PutUint16(record[3:], uint16(len(msg)))
	_, err := c.conn.Write(append(record, msg...))
	return err
}

// readRecord returns the next record and its header.
func (c *client13) readRecord() (typ byte, payload []byte, header []byte, err error) {
	header = make([]byte, 5)
	if _, err := io.ReadFull(c.conn, header); err != nil {
		return 0, nil, nil, err
	}
	size := int(binary.BigEndian.Uint16(header[3:]))
	if size > maxRecordPayload {
		return 0, nil, nil, errors.New("oversized TLS record")
	}
	payload = make([]byte, size)
	if _, err := io.ReadFull(c.conn, payload); err != nil {
		return 0, nil, nil, err
	}
	return header[0], payload, header, nil
}

func alertError(payload []byte) error {
	if len(payload) != 2 {
		return errors.New("the server sent a malformed alert")
	}
	if name, ok := ALERT_DESCRIPTIONS[payload[1]]; ok {
		return errors.Newf("the server sent the alert %s", name)
	}
	return errors.Newf("the server sent alert %d", payload[1])
}

// nextHandshakeMessage removes the first complete handshake message from buf.
func nextHandshakeMessage(buf *bytes.Buffer) (typ byte, body []byte, raw []byte, ok bool) {
	data := buf.Bytes()
	if len(data) < 4 {
		return 0, nil, nil, false
	}
	size := int(data[1])<<16 | int(data[2])<<8 | int(data[3])
	if len(data) < 4+size {
		return 0, nil, nil, false
	}
	raw = bytes.Clone(data[:4+size])
	buf.Next(4 + size)
	return raw[0], raw[4:], raw, true
}

// readServerHello reads unencrypted records up to a complete ServerHello or
// HelloRetryRequest.
func (c *client13) readServerHello() (*helloReply13, error) {
	for {
		typ, body, raw, ok := nextHandshakeMessage(&c.plain)
		if ok {
			if typ != HANDSHAKE_TYPE_ServerHello {
				return nil, errors.Newf("expected a ServerHello, got handshake message of type %d", typ)
			}
			return parseHelloReply13(body, raw)
		}

		recordType, payload, _, err := c.readRecord()
		if err != nil {
			return nil, err
		}
		switch recordType {
		case CONTENT_TYPE_Handshake:
			if c.plain.Len()+len(payload) > maxHandshake13Bytes {
				return nil, errors.New("oversized ServerHello")
			}
			c.plain.Write(payload)
		case CONTENT_TYPE_Alert:
			return nil, alertError(payload)
		case CONTENT_TYPE_ChangeCipherSpec:
			// Sent for middlebox compatibility and ignored (RFC 8446, appendix D.4).
		default:
			return nil, errors.Newf("unexpected record of type %d before the ServerHello", recordType)
		}
	}
}

func parseHelloReply13(body, raw []byte) (*helloReply13, error) {
	malformed := errors.New("malformed ServerHello")
	sh := &helloReply13{raw: raw}
	s := cryptobyte.String(body)
	var version uint16
	var random []byte
	var sessionID, extensions cryptobyte.String
	var compression uint8
	if !s.ReadUint16(&version) || !s.ReadBytes(&random, 32) || !s.ReadUint8LengthPrefixed(&sessionID) ||
		!s.ReadUint16(&sh.cipherSuite) || !s.ReadUint8(&compression) {
		return nil, malformed
	}
	sh.retry = bytes.Equal(random, helloRetryRequestRandom)
	if !s.Empty() && (!s.ReadUint16LengthPrefixed(&extensions) || !s.Empty()) {
		return nil, malformed
	}

	var selectedVersion uint16
	for !extensions.Empty() {
		var typ uint16
		var ext cryptobyte.String
		if !extensions.ReadUint16(&typ) || !extensions.ReadUint16LengthPrefixed(&ext) {
			return nil, malformed
		}
		switch typ {
		case extSupportedVersions:
			if !ext.ReadUint16(&selectedVersion) {
				return nil, malformed
			}
		case extKeyShare:
			if !ext.ReadUint16(&sh.group) {
				return nil, malformed
			}
			if !sh.retry {
				var share cryptobyte.String
				if !ext.ReadUint16LengthPrefixed(&share) {
					return nil, malformed
				}
				sh.keyShare = share
			}
		case extCookie:
			sh.cookie = bytes.Clone(ext)
		}
	}
	if selectedVersion != 0x0304 {
		return nil, errors.New("the server did not select TLS 1.3")
	}
	if sh.group == 0 {
		return nil, errors.New("the server sent no key share")
	}
	return sh, nil
}

// recordReader13 decrypts the records the server sends during the handshake.
type recordReader13 struct {
	aead cipher.AEAD
	iv   []byte
	seq  uint64
}

// open decrypts one record and returns its content type and content
// (RFC 8446, section 5.2).
func (r *recordReader13) open(header, payload []byte) (byte, []byte, error) {
	nonce := bytes.Clone(r.iv)
	for i := range 8 {
		nonce[len(nonce)-1-i] ^= byte(r.seq >> (8 * i))
	}
	r.seq++
	plain, err := r.aead.Open(nil, nonce, payload, header)
	if err != nil {
		return 0, nil, errors.New("failed to decrypt a handshake record")
	}
	// The content type is the last non-zero byte; zeros after it are padding.
	end := len(plain)
	for end > 0 && plain[end-1] == 0 {
		end--
	}
	if end == 0 {
		return 0, nil, errors.New("handshake record without a content type")
	}
	return plain[end-1], plain[:end-1], nil
}

// readEncrypted reads records until one adds handshake bytes to buf.
func (c *client13) readEncrypted(reader *recordReader13, buf *bytes.Buffer) error {
	for {
		recordType, payload, header, err := c.readRecord()
		if err != nil {
			return err
		}
		switch recordType {
		case CONTENT_TYPE_ChangeCipherSpec:
			continue
		case CONTENT_TYPE_Alert:
			return alertError(payload)
		case CONTENT_TYPE_Application:
		default:
			return errors.Newf("unexpected record of type %d during the handshake", recordType)
		}

		typ, content, err := reader.open(header, payload)
		if err != nil {
			return err
		}
		switch typ {
		case CONTENT_TYPE_Handshake:
			if buf.Len()+len(content) > maxHandshake13Bytes {
				return errors.New("oversized handshake")
			}
			buf.Write(content)
			return nil
		case CONTENT_TYPE_Alert:
			return alertError(content)
		default:
			return errors.Newf("unexpected encrypted record of type %d during the handshake", typ)
		}
	}
}

// parseCertificate13 parses the body of a TLS 1.3 Certificate message
// (RFC 8446, section 4.4.2).
func parseCertificate13(body []byte) ([]*x509.Certificate, error) {
	malformed := errors.New("malformed Certificate message")
	s := cryptobyte.String(body)
	var context, list cryptobyte.String
	if !s.ReadUint8LengthPrefixed(&context) || !s.ReadUint24LengthPrefixed(&list) || !s.Empty() {
		return nil, malformed
	}
	var certs []*x509.Certificate
	for !list.Empty() {
		var der, extensions cryptobyte.String
		if !list.ReadUint24LengthPrefixed(&der) || !list.ReadUint16LengthPrefixed(&extensions) {
			return nil, malformed
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errors.Wrap(err, "failed to parse a certificate of the server")
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("the server sent no certificate")
	}
	return certs, nil
}

// verifyCertificateVerify13 checks the signature of a server's
// CertificateVerify against the leaf certificate (RFC 8446, section 4.4.3).
func verifyCertificateVerify13(leaf *x509.Certificate, scheme uint16, signature, transcriptHash []byte) error {
	signed := bytes.Repeat([]byte{0x20}, 64)
	signed = append(signed, "TLS 1.3, server CertificateVerify"...)
	signed = append(signed, 0)
	signed = append(signed, transcriptHash...)

	mismatch := errors.Newf("the signature scheme 0x%04x of the CertificateVerify does not fit the key of the certificate", scheme)
	invalid := errors.New("the signature of the server's CertificateVerify is invalid")
	digest := func(h hash.Hash) []byte {
		h.Write(signed)
		return h.Sum(nil)
	}

	switch scheme {
	case 0x0904, 0x0905, 0x0906:
		pub, ok := leaf.PublicKey.(*mldsa.PublicKey)
		if !ok {
			return mismatch
		}
		want := map[uint16]mldsa.Parameters{0x0904: mldsa.MLDSA44(), 0x0905: mldsa.MLDSA65(), 0x0906: mldsa.MLDSA87()}[scheme]
		if pub.Parameters() != want {
			return mismatch
		}
		if err := mldsa.Verify(pub, signed, signature, nil); err != nil {
			return invalid
		}
	case 0x0403, 0x0503, 0x0603:
		pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return mismatch
		}
		// TLS 1.3 ties each ECDSA scheme to one curve.
		curve := map[uint16]string{0x0403: "P-256", 0x0503: "P-384", 0x0603: "P-521"}[scheme]
		if pub.Curve.Params().Name != curve {
			return mismatch
		}
		sum := map[uint16][]byte{0x0403: digest(sha256.New()), 0x0503: digest(sha512.New384()), 0x0603: digest(sha512.New())}[scheme]
		if !ecdsa.VerifyASN1(pub, sum, signature) {
			return invalid
		}
	case 0x0807:
		pub, ok := leaf.PublicKey.(ed25519.PublicKey)
		if !ok {
			return mismatch
		}
		if !ed25519.Verify(pub, signed, signature) {
			return invalid
		}
	case 0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b:
		pub, ok := leaf.PublicKey.(*rsa.PublicKey)
		if !ok {
			return mismatch
		}
		var h crypto.Hash
		switch scheme {
		case 0x0804, 0x0809:
			h = crypto.SHA256
		case 0x0805, 0x080a:
			h = crypto.SHA384
		default:
			h = crypto.SHA512
		}
		opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: h}
		if err := rsa.VerifyPSS(pub, h, digest(h.New()), signature, opts); err != nil {
			return invalid
		}
	default:
		return fmt.Errorf("the server signed its CertificateVerify with scheme 0x%04x, which was not offered for it", scheme)
	}
	return nil
}
