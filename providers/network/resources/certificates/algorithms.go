// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package certificates

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"

	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// PublicKeyBits is the size in bits of a public key crypto/x509 parses: the
// modulus size for RSA, the curve size for ECDSA, and the size of the encoded
// public key for Ed25519 and ML-DSA. 0 for any other key.
func PublicKeyBits(pub any) int64 {
	switch key := pub.(type) {
	case *rsa.PublicKey:
		return int64(key.N.BitLen())
	case *ecdsa.PublicKey:
		return int64(key.Curve.Params().BitSize)
	case ed25519.PublicKey:
		return 256
	case *mldsa.PublicKey:
		// The encoded public key size, as for Ed25519 above.
		return int64(key.Parameters().PublicKeySize() * 8)
	default:
		return 0
	}
}

// keyAlgorithm names a public key algorithm that crypto/x509 does not
// recognize. curve is set when the algorithm fixes the curve of its key.
type keyAlgorithm struct {
	name  string
	curve string
}

// keyOnlyAlgorithms maps subject public key OIDs that name no signature
// algorithm, or that name the key differently from the signature. ML-DSA is
// listed for a Go built against the FIPS 140-3 module v1.0.0, which does not
// parse it; the name matches what crypto/x509 reports otherwise.
var keyOnlyAlgorithms = map[string]keyAlgorithm{
	// RFC 8410
	"1.3.101.110": {name: "X25519", curve: "X25519"},
	"1.3.101.111": {name: "X448", curve: "X448"},
	"1.3.101.113": {name: "Ed448", curve: "Ed448"},
	// RFC 9881
	"2.16.840.1.101.3.4.3.17": {name: "ML-DSA"},
	"2.16.840.1.101.3.4.3.18": {name: "ML-DSA"},
	"2.16.840.1.101.3.4.3.19": {name: "ML-DSA"},
	// RFC 9935
	"2.16.840.1.101.3.4.4.1": {name: "ML-KEM-512"},
	"2.16.840.1.101.3.4.4.2": {name: "ML-KEM-768"},
	"2.16.840.1.101.3.4.4.3": {name: "ML-KEM-1024"},
}

// signatureOnlyAlgorithms maps signature OIDs whose name differs from the
// name of the key, or that name no key.
var signatureOnlyAlgorithms = map[string]string{
	// RFC 8410
	"1.3.101.113": "Ed448",
	// RFC 9881, for a Go built against the FIPS 140-3 module v1.0.0
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
}

// keyAndSignatureAlgorithms maps OIDs that name both the public key and the
// signature algorithm, under the same name.
var keyAndSignatureAlgorithms = map[string]string{
	// SLH-DSA, RFC 9909
	"2.16.840.1.101.3.4.3.20": "SLH-DSA-SHA2-128s",
	"2.16.840.1.101.3.4.3.21": "SLH-DSA-SHA2-128f",
	"2.16.840.1.101.3.4.3.22": "SLH-DSA-SHA2-192s",
	"2.16.840.1.101.3.4.3.23": "SLH-DSA-SHA2-192f",
	"2.16.840.1.101.3.4.3.24": "SLH-DSA-SHA2-256s",
	"2.16.840.1.101.3.4.3.25": "SLH-DSA-SHA2-256f",
	"2.16.840.1.101.3.4.3.26": "SLH-DSA-SHAKE-128s",
	"2.16.840.1.101.3.4.3.27": "SLH-DSA-SHAKE-128f",
	"2.16.840.1.101.3.4.3.28": "SLH-DSA-SHAKE-192s",
	"2.16.840.1.101.3.4.3.29": "SLH-DSA-SHAKE-192f",
	"2.16.840.1.101.3.4.3.30": "SLH-DSA-SHAKE-256s",
	"2.16.840.1.101.3.4.3.31": "SLH-DSA-SHAKE-256f",
	// Composite ML-DSA, RFC 10073
	"1.3.6.1.5.5.7.6.37": "MLDSA44-RSA2048-PSS-SHA256",
	"1.3.6.1.5.5.7.6.38": "MLDSA44-RSA2048-PKCS15-SHA256",
	"1.3.6.1.5.5.7.6.39": "MLDSA44-Ed25519-SHA512",
	"1.3.6.1.5.5.7.6.40": "MLDSA44-ECDSA-P256-SHA256",
	"1.3.6.1.5.5.7.6.41": "MLDSA65-RSA3072-PSS-SHA512",
	"1.3.6.1.5.5.7.6.42": "MLDSA65-RSA3072-PKCS15-SHA512",
	"1.3.6.1.5.5.7.6.43": "MLDSA65-RSA4096-PSS-SHA512",
	"1.3.6.1.5.5.7.6.44": "MLDSA65-RSA4096-PKCS15-SHA512",
	"1.3.6.1.5.5.7.6.45": "MLDSA65-ECDSA-P256-SHA512",
	"1.3.6.1.5.5.7.6.46": "MLDSA65-ECDSA-P384-SHA512",
	"1.3.6.1.5.5.7.6.47": "MLDSA65-ECDSA-brainpoolP256r1-SHA512",
	"1.3.6.1.5.5.7.6.48": "MLDSA65-Ed25519-SHA512",
	"1.3.6.1.5.5.7.6.49": "MLDSA87-ECDSA-P384-SHA512",
	"1.3.6.1.5.5.7.6.50": "MLDSA87-ECDSA-brainpoolP384r1-SHA512",
	"1.3.6.1.5.5.7.6.51": "MLDSA87-Ed448-SHAKE256",
	"1.3.6.1.5.5.7.6.52": "MLDSA87-RSA3072-PSS-SHA512",
	"1.3.6.1.5.5.7.6.53": "MLDSA87-RSA4096-PSS-SHA512",
	"1.3.6.1.5.5.7.6.54": "MLDSA87-ECDSA-P521-SHA512",
}

func lookupKeyAlgorithm(oid string) (keyAlgorithm, bool) {
	if alg, ok := keyOnlyAlgorithms[oid]; ok {
		return alg, true
	}
	if name, ok := keyAndSignatureAlgorithms[oid]; ok {
		return keyAlgorithm{name: name}, true
	}
	return keyAlgorithm{}, false
}

func lookupSignatureAlgorithm(oid string) (string, bool) {
	if name, ok := signatureOnlyAlgorithms[oid]; ok {
		return name, true
	}
	name, ok := keyAndSignatureAlgorithms[oid]
	return name, ok
}

// PublicKeyInfo describes a subject public key.
type PublicKeyInfo struct {
	Algorithm string
	Bits      int64
	// Curve is empty when the key has no named curve.
	Curve string
}

// PublicKey reports the algorithm, size and curve of a subject public key, as
// crypto/x509 hands it over for a certificate or a certificate request: the
// parsed algorithm and key, and the DER subjectPublicKeyInfo. Keys that
// crypto/x509 parses keep the names it gives them. For the others the
// algorithm is read from the subjectPublicKeyInfo OID, and the size is that
// of the encoded public key, as for Ed25519 and ML-DSA.
func PublicKey(algorithm x509.PublicKeyAlgorithm, pub any, rawSubjectPublicKeyInfo []byte) PublicKeyInfo {
	if algorithm != x509.UnknownPublicKeyAlgorithm {
		res := PublicKeyInfo{
			Algorithm: algorithm.String(),
			Bits:      PublicKeyBits(pub),
		}
		switch key := pub.(type) {
		case *ecdsa.PublicKey:
			res.Curve = key.Curve.Params().Name
		case ed25519.PublicKey:
			res.Curve = "Ed25519"
		}
		return res
	}

	oid, key, ok := parseSubjectPublicKeyInfo(rawSubjectPublicKeyInfo)
	if !ok {
		return PublicKeyInfo{Algorithm: algorithm.String()}
	}
	alg, ok := lookupKeyAlgorithm(oid.String())
	if !ok {
		return PublicKeyInfo{Algorithm: oid.String()}
	}
	return PublicKeyInfo{Algorithm: alg.name, Bits: int64(len(key) * 8), Curve: alg.curve}
}

// parseSubjectPublicKeyInfo reads the algorithm OID and the public key bytes
// of a DER SubjectPublicKeyInfo (RFC 5280, 4.1).
func parseSubjectPublicKeyInfo(der []byte) (asn1.ObjectIdentifier, []byte, bool) {
	input := cryptobyte.String(der)
	var spki, algID cryptobyte.String
	var oid asn1.ObjectIdentifier
	var key asn1.BitString
	if !input.ReadASN1(&spki, cryptobyte_asn1.SEQUENCE) ||
		!spki.ReadASN1(&algID, cryptobyte_asn1.SEQUENCE) ||
		!algID.ReadASN1ObjectIdentifier(&oid) ||
		!spki.ReadASN1BitString(&key) {
		return nil, nil, false
	}
	return oid, key.Bytes, true
}

// SignatureAlgorithm names the algorithm a signed object is signed with,
// given the algorithm crypto/x509 parsed and the object's DER encoding. It
// works for certificates and certificate requests, which share the outer
// shape: the signed content, then the signatureAlgorithm (RFC 5280, 4.1.1.2;
// RFC 2986, 4.2). crypto/x509 does not recognize SLH-DSA, composite ML-DSA or
// Ed448 signatures; for those the OID is read from the outer
// signatureAlgorithm.
func SignatureAlgorithm(algorithm x509.SignatureAlgorithm, raw []byte) string {
	if algorithm != x509.UnknownSignatureAlgorithm {
		return algorithm.String()
	}

	input := cryptobyte.String(raw)
	var signed, algID cryptobyte.String
	var oid asn1.ObjectIdentifier
	if !input.ReadASN1(&signed, cryptobyte_asn1.SEQUENCE) ||
		!signed.SkipASN1(cryptobyte_asn1.SEQUENCE) ||
		!signed.ReadASN1(&algID, cryptobyte_asn1.SEQUENCE) ||
		!algID.ReadASN1ObjectIdentifier(&oid) {
		return algorithm.String()
	}
	if name, ok := lookupSignatureAlgorithm(oid.String()); ok {
		return name
	}
	return oid.String()
}
