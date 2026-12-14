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

// errUnknownKeyAlgorithm is the text golang.org/x/crypto/ssh puts in the
// error for a key type it does not know. It is not API;
// TestUnknownKeyAlgorithmError fails if the wording changes.
const errUnknownKeyAlgorithm = "unknown key algorithm"

// keyAlgoDSA is the ssh-dss key type (RFC 4253 section 6.6).
const keyAlgoDSA = "ssh-dss"

// PublicKey describes an OpenSSH public key.
type PublicKey struct {
	// Algorithm is the key type, for example ssh-ed25519 or ssh-dss.
	Algorithm string
	// Bits is the key size: the RSA modulus or DSA prime length, the ECDSA
	// curve size, 256 for Ed25519, and for a type golang.org/x/crypto/ssh
	// does not know, the size ssh-keygen -l prints (see OpenSSHKeyType). 0
	// when the type has no known size.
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
// Key types whose size golang.org/x/crypto/ssh does not expose, such as
// OpenSSH's ssh-mldsa44-ed25519, are returned with their algorithm and
// fingerprint, and with the size OpenSSHKeyType knows for them, or 0 bits.
// golang.org/x/crypto/ssh parses ssh-mldsa44-ed25519 and its certificate from
// v0.61 on, and does not know the @openssh.com names, so both paths below
// look the size up.
func ParsePublicKeyLine(line string) (PublicKey, bool) {
	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || pub == nil {
		return parseRawKeyLine(line)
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
	if key.Bits == 0 {
		if t, ok := OpenSSHKeyType(key.Algorithm); ok {
			key.Bits = t.Bits
		}
	}
	return key, true
}

// parseRawKeyLine reads a `<type> <base64> [comment]` line without
// golang.org/x/crypto/ssh, for ssh-dss keys and for key types it does not
// know. The blob must start with the type named on the line, as ssh-keygen
// requires. Lines with options in front of the key are not read.
func parseRawKeyLine(line string) (PublicKey, bool) {
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return PublicKey{}, false
	}
	algorithm := fields[0]
	blob, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || blobKeyType(blob) != algorithm {
		return PublicKey{}, false
	}
	key := PublicKey{
		Algorithm:   algorithm,
		Comment:     strings.Join(fields[2:], " "),
		Fingerprint: fingerprintSHA256(blob),
	}
	if algorithm == keyAlgoDSA {
		bits, ok := dsaBits(blob)
		if !ok {
			return PublicKey{}, false
		}
		key.Bits = bits
		return key, true
	}
	// A type golang.org/x/crypto/ssh knows but could not read is a broken
	// key, not a new type.
	if _, err := ssh.ParsePublicKey(blob); err == nil || !strings.Contains(err.Error(), errUnknownKeyAlgorithm) {
		return PublicKey{}, false
	}
	if t, ok := OpenSSHKeyType(algorithm); ok {
		key.Bits = t.Bits
	}
	return key, true
}

// KeyType is an OpenSSH key type whose size golang.org/x/crypto/ssh does not
// report.
type KeyType struct {
	// ShortName is the name ssh-keygen -l prints in parentheses, for
	// example MLDSA44-ED25519.
	ShortName string
	// Bits is the size ssh-keygen -l prints. OpenSSH fixes it per type (the
	// keybits of its sshkey_impl), not per key.
	Bits int64
}

// openSSHKeyTypes are the key types golang.org/x/crypto/ssh reports no size
// for, with the keybits OpenSSH gives them in ssh-mldsa-eddsa.c. OpenSSH 10.5
// named the ML-DSA-44 + Ed25519 composite key with an @openssh.com suffix
// and gave it 256 bits; OpenSSH 10.6 replaced it with the IANA-registered
// name and 512 bits, the size of the private key.
var openSSHKeyTypes = map[string]KeyType{
	"ssh-mldsa44-ed25519":                      {"MLDSA44-ED25519", 512},
	"ssh-mldsa44-ed25519-cert":                 {"MLDSA44-ED25519-CERT", 512},
	"ssh-mldsa44-ed25519@openssh.com":          {"MLDSA44-ED25519", 256},
	"ssh-mldsa44-ed25519-cert-v01@openssh.com": {"MLDSA44-ED25519-CERT", 256},
}

// OpenSSHKeyType returns what OpenSSH reports for a key type whose size
// golang.org/x/crypto/ssh does not report. ok is false for any other type.
func OpenSSHKeyType(name string) (KeyType, bool) {
	t, ok := openSSHKeyTypes[name]
	return t, ok
}

// blobKeyType returns the key type string a public key blob starts with, or
// "" when the blob is too short to hold one.
func blobKeyType(blob []byte) string {
	if len(blob) < 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(blob)
	if n == 0 || uint64(n) > uint64(len(blob)-4) {
		return ""
	}
	return string(blob[4 : 4+n])
}

// DSAKeyBits returns the length of the prime p of an ssh-dss public key
// blob, without golang.org/x/crypto/ssh, which refuses DSA. ok is false when
// the blob is not a complete ssh-dss key.
func DSAKeyBits(blob []byte) (int64, bool) {
	return dsaBits(blob)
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
