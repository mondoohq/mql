// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package sshutil derives cryptographic posture (key algorithm and size) from
// OpenSSH public keys. Providers use it to surface SSH key algorithm and key
// size for post-quantum-cryptography readiness audits.
package sshutil

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"math/big"
	"strings"

	"golang.org/x/crypto/ssh"
)

// ParsePublicKey extracts the key algorithm and size in bits from an
// OpenSSH-format public key. It returns ("", 0) when the key cannot be parsed
// so weak-key audits can distinguish "unparseable" from a known algorithm.
func ParsePublicKey(publicKey string) (algorithm string, bits int64) {
	algorithm, bits, _, _ = ParseAuthorizedKey(publicKey)
	return algorithm, bits
}

// ParseAuthorizedKey extracts the algorithm, size in bits, and trailing comment
// from a single OpenSSH-format public key line. ok is false when the line
// cannot be parsed so weak-key audits can distinguish "unparseable" from a
// known algorithm.
func ParseAuthorizedKey(line string) (algorithm string, bits int64, comment string, ok bool) {
	key, ok := ParsePublicKeyLine(line)
	return key.Algorithm, key.Bits, key.Comment, ok
}

// keyAlgoDSA is the ssh-dss key type (RFC 4253 section 6.6).
const keyAlgoDSA = "ssh-dss"

// PublicKey describes an OpenSSH public key.
type PublicKey struct {
	// Algorithm is the key type, for example ssh-ed25519 or ssh-dss.
	Algorithm string
	// Bits is the key size: the RSA modulus or DSA prime length, the ECDSA
	// curve size, 256 for Ed25519. 0 when the type has no known size.
	Bits int64
	// Comment is the text after the key, often user@host.
	Comment string
	// Fingerprint is the SHA-256 fingerprint as ssh-keygen -l prints it,
	// "SHA256:" followed by unpadded base64.
	Fingerprint string
}

// ParsePublicKeyLine reads one OpenSSH public key line, as found in a .pub
// file or authorized_keys. ok is false when the line holds no key it can
// read. ssh-dss keys are read without golang.org/x/crypto/ssh, whose newer
// versions refuse DSA, since a DSA key is what a weak-key audit looks for.
func ParsePublicKeyLine(line string) (PublicKey, bool) {
	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || pub == nil {
		return parseDSALine(line)
	}
	blob := pub.Marshal()
	key := PublicKey{
		Algorithm:   pub.Type(),
		Comment:     comment,
		Fingerprint: fingerprintSHA256(blob),
	}
	if key.Algorithm == keyAlgoDSA {
		key.Bits, _ = dsaBits(blob)
		return key, true
	}
	if ck, isCrypto := pub.(ssh.CryptoPublicKey); isCrypto {
		switch k := ck.CryptoPublicKey().(type) {
		case *rsa.PublicKey:
			key.Bits = int64(k.N.BitLen())
		case *ecdsa.PublicKey:
			key.Bits = int64(k.Curve.Params().BitSize)
		case ed25519.PublicKey:
			key.Bits = 256
		}
	}
	return key, true
}

// parseDSALine reads a `ssh-dss <base64> [comment]` line without
// golang.org/x/crypto/ssh. Lines with options in front of the key are not
// read.
func parseDSALine(line string) (PublicKey, bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 || fields[0] != keyAlgoDSA {
		return PublicKey{}, false
	}
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil {
		return PublicKey{}, false
	}
	bits, ok := dsaBits(blob)
	if !ok {
		return PublicKey{}, false
	}
	return PublicKey{
		Algorithm:   keyAlgoDSA,
		Bits:        bits,
		Comment:     strings.Join(fields[2:], " "),
		Fingerprint: fingerprintSHA256(blob),
	}, true
}

// dsaBits returns the length of the prime p of an ssh-dss key blob (RFC 4253
// section 6.6: string "ssh-dss", mpint p, q, g, y). ok is false when the blob
// is not a complete ssh-dss key.
func dsaBits(blob []byte) (int64, bool) {
	var fields [5][]byte
	rest := blob
	for i := range fields {
		if len(rest) < 4 {
			return 0, false
		}
		n := binary.BigEndian.Uint32(rest)
		rest = rest[4:]
		if uint64(n) > uint64(len(rest)) {
			return 0, false
		}
		fields[i], rest = rest[:n], rest[n:]
	}
	if string(fields[0]) != keyAlgoDSA || len(rest) != 0 {
		return 0, false
	}
	return int64(new(big.Int).SetBytes(fields[1]).BitLen()), true
}

// fingerprintSHA256 formats the SHA-256 fingerprint of a public key blob as
// ssh-keygen -l does.
func fingerprintSHA256(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}
