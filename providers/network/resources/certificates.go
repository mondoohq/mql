// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/util/convert"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/checksums"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/resources/certificates"
	"go.mondoo.com/mql/types"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

func pkixnameToMql(runtime *plugin.Runtime, name pkix.Name, id string) (*mqlPkixName, error) {
	names := map[string]any{}
	for i := range name.Names {
		key := name.Names[i].Type.String()
		names[key] = fmt.Sprintf("%v", name.Names[i].Value)
	}

	extraNames := map[string]any{}
	for i := range name.ExtraNames {
		key := name.ExtraNames[i].Type.String()
		extraNames[key] = fmt.Sprintf("%v", name.ExtraNames[i].Value)
	}

	r, err := CreateResource(runtime, "pkix.name", map[string]*llx.RawData{
		"id":                 llx.StringData(id),
		"dn":                 llx.StringData(name.String()),
		"serialNumber":       llx.StringData(name.SerialNumber),
		"commonName":         llx.StringData(name.CommonName),
		"country":            llx.ArrayData(llx.TArr2Raw(name.Country), types.String),
		"organization":       llx.ArrayData(llx.TArr2Raw(name.Organization), types.String),
		"organizationalUnit": llx.ArrayData(llx.TArr2Raw(name.OrganizationalUnit), types.String),
		"locality":           llx.ArrayData(llx.TArr2Raw(name.Locality), types.String),
		"province":           llx.ArrayData(llx.TArr2Raw(name.Province), types.String),
		"streetAddress":      llx.ArrayData(llx.TArr2Raw(name.StreetAddress), types.String),
		"postalCode":         llx.ArrayData(llx.TArr2Raw(name.PostalCode), types.String),
		"names":              llx.MapData(names, types.String),
		"extraNames":         llx.MapData(extraNames, types.String),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlPkixName), nil
}

func ExtensionValueToReadableFormat(ext pkix.Extension) (string, error) {
	readableValue := string(ext.Value)
	switch {
	case ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 14}): // Subject Key Identifier
		var subjectKeyID []byte
		if _, err := asn1.Unmarshal(ext.Value, &subjectKeyID); err != nil {
			log.Warn().Err(err).Msg("Error unmarshalling Subject Key ID")
		} else {
			log.Debug().Msg("Extension Identified as Subject Key ID")
			hexString := strings.ToUpper(hex.EncodeToString(subjectKeyID))

			var pairs []string
			for i := 0; i < len(hexString); i += 2 {
				pairs = append(pairs, hexString[i:i+2])
			}

			readableValue = strings.Join(pairs, ":")
		}
	case ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}): // Subject Alternative Name
		var rawValues []asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &rawValues); err != nil {
			log.Warn().Err(err).Msg("Error unmarshalling Subject Alternative Name")
		} else {
			log.Debug().Msg("Extension Identified as Subject Alternative Name")
			var sans []string
			for _, raw := range rawValues {
				sans = append(sans, string(raw.Bytes))
			}
			readableValue = strings.Join(sans, " | ")
		}
	default:
		log.Debug().Msg("Unknown or unhandled extension")
	}
	return readableValue, nil
}

func pkixextensionToMql(runtime *plugin.Runtime, ext pkix.Extension, fingerprint string, id string) (*mqlPkixExtension, error) {
	value, err := ExtensionValueToReadableFormat(ext)
	if err != nil {
		value = string(ext.Value)
	}
	r, err := CreateResource(runtime, "pkix.extension", map[string]*llx.RawData{
		"id":         llx.StringData(id),
		"identifier": llx.StringData(fingerprint + ":" + id),
		"critical":   llx.BoolData(ext.Critical),
		"value":      llx.StringData(value),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlPkixExtension), nil
}

func (r *mqlCertificates) id() (string, error) {
	return checksums.New.Add(r.Pem.Data).String(), nil
}

type mqlCertificatesInternal struct {
	lock    sync.Mutex
	parsed  bool
	certs   []*x509.Certificate
	skipped int
	err     error
}

// parsePem decodes the bundle once and shares the result between list and
// unparseable. Blocks that x509 rejects are skipped rather than failing the
// whole bundle: trust stores in the wild carry roots Go will not parse, and
// losing every root because of one of them leaves audits with nothing to read.
func (r *mqlCertificates) parsePem() ([]*x509.Certificate, int, error) {
	r.lock.Lock()
	defer r.lock.Unlock()

	if !r.parsed {
		r.parsed = true

		pem := r.GetPem()
		if pem.Error != nil {
			r.err = errors.New("certificates are missing pem data: " + pem.Error.Error())
		} else {
			r.certs, r.skipped, r.err = certificates.ParseCertsFromPEMPartial(strings.NewReader(pem.Data))
			if r.err != nil {
				r.err = errors.New("certificate has invalid pem data: " + r.err.Error())
			} else if r.skipped > 0 {
				log.Warn().Int("skipped", r.skipped).Int("parsed", len(r.certs)).
					Msg("skipped certificates that could not be parsed")
			}
		}
	}

	return r.certs, r.skipped, r.err
}

func (r *mqlCertificates) list() ([]any, error) {
	certs, _, err := r.parsePem()
	if err != nil {
		return nil, err
	}

	return CertificatesToMqlCertificates(r.MqlRuntime, certs)
}

func (r *mqlCertificates) unparseable() (int64, error) {
	_, skipped, err := r.parsePem()
	if err != nil {
		return 0, err
	}

	return int64(skipped), nil
}

// CertificatesToMqlCertificates takes a collection of x509 certs
// and converts it into MQL certificate objects
func CertificatesToMqlCertificates(runtime *plugin.Runtime, certs []*x509.Certificate) ([]any, error) {
	res := []any{}
	// to create certificate resources
	for i := range certs {
		cert := certs[i]

		if cert == nil {
			continue
		}

		certdata, err := certificates.EncodeCertAsPEM(cert)
		if err != nil {
			return nil, err
		}

		r, err := CreateResource(runtime, "certificate", map[string]*llx.RawData{
			"pem": llx.StringData(string(certdata)),
			// NOTE: if we do not set the hash here, it will generate the cache content before we can store it
			// we are using the hashes for the id, therefore it is required during creation
			"fingerprints": llx.MapData(certificates.Fingerprints(cert), types.String),
		})
		if err != nil {
			return nil, err
		}

		c := r.(*mqlCertificate)
		c.cert = plugin.TValue[*x509.Certificate]{
			Data:  cert,
			State: plugin.StateIsSet,
		}

		res = append(res, c)
	}
	return res, nil
}

func (r *mqlCertificate) id() (string, error) {
	fp := r.GetFingerprints()
	if fp.Error != nil {
		return "", fp.Error
	}
	x, ok := fp.Data["sha256"]
	if !ok {
		return "", errors.New("missing sha256 fingerprints for certificate")
	}

	return "certificate:" + x.(string), nil
}

// oidSCTList is the OID for the Certificate Transparency SCT List extension (1.3.6.1.4.1.11129.2.4.2)
var oidSCTList = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 2}

func certificateHasSCTs(cert *x509.Certificate) bool {
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidSCTList) {
			return true
		}
	}
	return false
}

func publicKeyBitSize(cert *x509.Certificate) int64 {
	switch key := cert.PublicKey.(type) {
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

// certPublicKey describes a certificate's subject public key.
type certPublicKey struct {
	algorithm string
	bits      int64
	// curve is empty when the key has no named curve.
	curve string
}

// publicKeyOf reports the public key algorithm, size and curve. Keys that
// crypto/x509 parses keep the names it gives them. For the others the
// algorithm is read from the subjectPublicKeyInfo OID, and the size is that
// of the encoded public key, as for Ed25519 and ML-DSA.
func publicKeyOf(cert *x509.Certificate) certPublicKey {
	if cert.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		res := certPublicKey{
			algorithm: cert.PublicKeyAlgorithm.String(),
			bits:      publicKeyBitSize(cert),
		}
		switch key := cert.PublicKey.(type) {
		case *ecdsa.PublicKey:
			res.curve = key.Curve.Params().Name
		case ed25519.PublicKey:
			res.curve = "Ed25519"
		}
		return res
	}

	oid, key, ok := parseSubjectPublicKeyInfo(cert.RawSubjectPublicKeyInfo)
	if !ok {
		return certPublicKey{algorithm: cert.PublicKeyAlgorithm.String()}
	}
	alg, ok := lookupKeyAlgorithm(oid.String())
	if !ok {
		return certPublicKey{algorithm: oid.String()}
	}
	return certPublicKey{algorithm: alg.name, bits: int64(len(key) * 8), curve: alg.curve}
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

// signingAlgorithmOf names the algorithm the certificate is signed with.
// crypto/x509 does not recognize SLH-DSA, composite ML-DSA or Ed448
// signatures; for those the OID is read from the certificate's outer
// signatureAlgorithm (RFC 5280, 4.1.1.2).
func signingAlgorithmOf(cert *x509.Certificate) string {
	if cert.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		return cert.SignatureAlgorithm.String()
	}

	input := cryptobyte.String(cert.Raw)
	var certificate, algID cryptobyte.String
	var oid asn1.ObjectIdentifier
	if !input.ReadASN1(&certificate, cryptobyte_asn1.SEQUENCE) ||
		!certificate.SkipASN1(cryptobyte_asn1.SEQUENCE) ||
		!certificate.ReadASN1(&algID, cryptobyte_asn1.SEQUENCE) ||
		!algID.ReadASN1ObjectIdentifier(&oid) {
		return cert.SignatureAlgorithm.String()
	}
	if name, ok := lookupSignatureAlgorithm(oid.String()); ok {
		return name
	}
	return oid.String()
}

type mqlCertificateInternal struct {
	cert             plugin.TValue[*x509.Certificate]
	allCertFieldsSet bool
	lock             sync.Mutex
}

func (s *mqlCertificate) parse() ([]*x509.Certificate, error) {
	pem := s.GetPem()
	if pem.Error != nil {
		return nil, errors.New("certificate is missing pem data: " + pem.Error.Error())
	}

	certs, err := certificates.ParseCertsFromPEM(strings.NewReader(pem.Data))
	if err != nil {
		return nil, errors.New("certificate has invalid pem data: " + err.Error())
	}

	return certs, nil
}

func (s *mqlCertificate) getGoCert() error {
	s.lock.Lock()
	defer s.lock.Unlock()

	if s.cert.State&plugin.StateIsSet == 0 {
		certs, err := s.parse()
		if err != nil {
			s.cert = plugin.TValue[*x509.Certificate]{State: plugin.StateIsSet, Error: err}
			return err
		}

		if len(certs) > 1 {
			log.Error().Msg("pem for cert contains more than one certificate, ignore additional certificates")
		}

		s.cert = plugin.TValue[*x509.Certificate]{Data: certs[0], State: plugin.StateIsSet}
	}

	if !s.allCertFieldsSet {
		s.allCertFieldsSet = true

		cert := s.cert.Data
		s.Fingerprints = plugin.TValue[map[string]any]{Data: certificates.Fingerprints(cert), State: plugin.StateIsSet}
		s.Serial = plugin.TValue[string]{Data: certificates.SerialToHumanString(cert.SerialNumber), State: plugin.StateIsSet}
		s.SubjectKeyID = plugin.TValue[string]{Data: certificates.HexEncodeToHumanString(cert.SubjectKeyId), State: plugin.StateIsSet}
		s.AuthorityKeyID = plugin.TValue[string]{Data: certificates.HexEncodeToHumanString(cert.AuthorityKeyId), State: plugin.StateIsSet}
		s.Version = plugin.TValue[int64]{Data: int64(cert.Version), State: plugin.StateIsSet}
		s.IsCA = plugin.TValue[bool]{Data: cert.IsCA, State: plugin.StateIsSet}
		s.NotBefore = plugin.TValue[*time.Time]{Data: &cert.NotBefore, State: plugin.StateIsSet}
		s.NotAfter = plugin.TValue[*time.Time]{Data: &cert.NotAfter, State: plugin.StateIsSet}
		diff := cert.NotAfter.Unix() - time.Now().Unix()
		expiresIn := llx.DurationToTime(diff)
		s.ExpiresIn = plugin.TValue[*time.Time]{Data: &expiresIn, State: plugin.StateIsSet}
		s.SigningAlgorithm = plugin.TValue[string]{Data: signingAlgorithmOf(cert), State: plugin.StateIsSet}
		s.Signature = plugin.TValue[string]{Data: hex.EncodeToString(cert.Signature), State: plugin.StateIsSet}
		s.CrlDistributionPoints = plugin.TValue[[]any]{Data: llx.TArr2Raw(cert.CRLDistributionPoints), State: plugin.StateIsSet}
		s.OcspServer = plugin.TValue[[]any]{Data: llx.TArr2Raw(cert.OCSPServer), State: plugin.StateIsSet}
		s.IssuingCertificateUrl = plugin.TValue[[]any]{Data: llx.TArr2Raw(cert.IssuingCertificateURL), State: plugin.StateIsSet}
		pub := publicKeyOf(cert)
		s.PublicKeyAlgorithm = plugin.TValue[string]{Data: pub.algorithm, State: plugin.StateIsSet}
		s.PublicKeyBits = plugin.TValue[int64]{Data: pub.bits, State: plugin.StateIsSet}
		if pub.curve != "" {
			s.PublicKeyCurve = plugin.TValue[string]{Data: pub.curve, State: plugin.StateIsSet}
		} else {
			s.PublicKeyCurve = plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull}
		}
		s.IsExpired = plugin.TValue[bool]{Data: time.Now().After(cert.NotAfter), State: plugin.StateIsSet}
		s.HasSCTs = plugin.TValue[bool]{Data: certificateHasSCTs(cert), State: plugin.StateIsSet}
		if cert.MaxPathLen > 0 || cert.MaxPathLenZero {
			s.MaxPathLen = plugin.TValue[int64]{Data: int64(cert.MaxPathLen), State: plugin.StateIsSet}
		} else {
			s.MaxPathLen = plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}
		}
	}

	// in case the cert was already set, use the cached error state
	return s.cert.Error
}

func (s *mqlCertificate) fingerprints() (map[string]any, error) {
	return nil, s.getGoCert()
}

func (s *mqlCertificate) serial() (string, error) {
	// TODO: we may want return bytes and leave the printing to runtime
	return "", s.getGoCert()
}

func (s *mqlCertificate) subjectKeyID() (string, error) {
	// TODO: we may want return bytes and leave the printing to runtime
	return "", s.getGoCert()
}

func (s *mqlCertificate) authorityKeyID() (string, error) {
	// TODO: we may want return bytes and leave the printing to runtime
	return "", s.getGoCert()
}

func (s *mqlCertificate) subject() (*mqlPkixName, error) {
	if err := s.getGoCert(); err != nil {
		return nil, err
	}

	fingerprint := hex.EncodeToString(certificates.Sha256Hash(s.cert.Data))
	mqlSubject, err := pkixnameToMql(s.MqlRuntime, s.cert.Data.Subject, fingerprint+":subject")
	if err != nil {
		return nil, err
	}
	return mqlSubject, nil
}

func (s *mqlCertificate) issuer() (*mqlPkixName, error) {
	if err := s.getGoCert(); err != nil {
		return nil, err
	}

	fingerprint := hex.EncodeToString(certificates.Sha256Hash(s.cert.Data))
	mqlIssuer, err := pkixnameToMql(s.MqlRuntime, s.cert.Data.Issuer, fingerprint+":issuer")
	if err != nil {
		return nil, err
	}
	return mqlIssuer, nil
}

func (s *mqlCertificate) version() (int64, error) {
	return 0, s.getGoCert()
}

func (s *mqlCertificate) isCA() (bool, error) {
	return false, s.getGoCert()
}

func (s *mqlCertificate) notBefore() (*time.Time, error) {
	return nil, s.getGoCert()
}

func (s *mqlCertificate) notAfter() (*time.Time, error) {
	return nil, s.getGoCert()
}

func (s *mqlCertificate) expiresIn() (*time.Time, error) {
	return nil, s.getGoCert()
}

var keyusageNames = map[x509.KeyUsage]string{
	x509.KeyUsageDigitalSignature:  "DigitalSignature",
	x509.KeyUsageContentCommitment: "ContentCommitment",
	x509.KeyUsageKeyEncipherment:   "KeyEncipherment",
	x509.KeyUsageDataEncipherment:  "DataEncipherment",
	x509.KeyUsageKeyAgreement:      "KeyAgreement",
	x509.KeyUsageCertSign:          "CertificateSign",
	x509.KeyUsageCRLSign:           "CRLSign",
	x509.KeyUsageEncipherOnly:      "EncipherOnly",
	x509.KeyUsageDecipherOnly:      "DecipherOnly",
}

func (s *mqlCertificate) keyUsage() ([]any, error) {
	if err := s.getGoCert(); err != nil {
		return nil, err
	}

	res := []any{}
	for k := range keyusageNames {
		if s.cert.Data.KeyUsage&k != 0 {
			res = append(res, keyusageNames[k])
		}
	}

	return res, nil
}

var extendendkeyusageNames = map[x509.ExtKeyUsage]string{
	x509.ExtKeyUsageAny:                            "Any",
	x509.ExtKeyUsageServerAuth:                     "ServerAuth",
	x509.ExtKeyUsageClientAuth:                     "ClientAuth",
	x509.ExtKeyUsageCodeSigning:                    "CodeSigning",
	x509.ExtKeyUsageEmailProtection:                "EmailProtection",
	x509.ExtKeyUsageIPSECEndSystem:                 "IPSECEndSystem",
	x509.ExtKeyUsageIPSECTunnel:                    "IPSECTunnel",
	x509.ExtKeyUsageIPSECUser:                      "IPSECUser",
	x509.ExtKeyUsageTimeStamping:                   "TimeStamping",
	x509.ExtKeyUsageOCSPSigning:                    "OCSPSigning",
	x509.ExtKeyUsageMicrosoftServerGatedCrypto:     "MicrosoftServerGatedCrypto",
	x509.ExtKeyUsageNetscapeServerGatedCrypto:      "NetscapeServerGatedCrypto",
	x509.ExtKeyUsageMicrosoftCommercialCodeSigning: "MicrosoftCommercialCodeSigning",
	x509.ExtKeyUsageMicrosoftKernelCodeSigning:     "MicrosoftKernelCodeSigning",
}

func (s *mqlCertificate) extendedKeyUsage() ([]any, error) {
	if err := s.getGoCert(); err != nil {
		return nil, err
	}

	res := []any{}
	for i := range s.cert.Data.ExtKeyUsage {
		entry := s.cert.Data.ExtKeyUsage[i]
		val, ok := extendendkeyusageNames[entry]
		if !ok {
			return nil, fmt.Errorf("unknown extended key usage %d", s.cert.Data.KeyUsage)
		}
		res = append(res, val)
	}
	return res, nil
}

func (s *mqlCertificate) extensions() ([]any, error) {
	if err := s.getGoCert(); err != nil {
		return nil, err
	}

	cert := s.cert.Data
	res := []any{}
	fingerprint := hex.EncodeToString(certificates.Sha256Hash(cert))
	for i := range cert.Extensions {
		extension := cert.Extensions[i]
		ext, err := pkixextensionToMql(s.MqlRuntime, extension, fingerprint, extension.Id.String())
		if err != nil {
			return nil, err
		}
		res = append(res, ext)
	}
	return res, nil
}

func (s *mqlCertificate) sanExtension() (*mqlPkixSanExtension, error) {
	if err := s.getGoCert(); err != nil {
		return nil, err
	}

	cert := s.cert.Data
	fingerprint := hex.EncodeToString(certificates.Sha256Hash(cert))
	extension := certificates.GetSanExtension(cert)
	if extension == nil {
		s.SanExtension.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	ext, err := pkixextensionToMql(s.MqlRuntime, *extension, fingerprint, extension.Id.String())
	if err != nil {
		return nil, err
	}

	dnsNames, emailAddresses, ipAddresses, URIs, err := certificates.ParseSANExtension(extension.Value)
	if err != nil {
		return nil, err
	}

	ipAddressesValues := []any{}
	for i := range ipAddresses {
		ipAddressesValues = append(ipAddressesValues, ipAddresses[i].String())
	}

	uriValues := []any{}
	for i := range URIs {
		uriValues = append(uriValues, URIs[i].String())
	}

	r, err := CreateResource(s.MqlRuntime, "pkix.sanExtension", map[string]*llx.RawData{
		"extension":      llx.ResourceData(ext, "pkix.extension"),
		"dnsNames":       llx.ArrayData(convert.SliceAnyToInterface(dnsNames), types.String),
		"ipAddresses":    llx.ArrayData(ipAddressesValues, types.String),
		"emailAddresses": llx.ArrayData(convert.SliceAnyToInterface(emailAddresses), types.String),
		"uris":           llx.ArrayData(uriValues, types.String),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlPkixSanExtension), nil
}

func (s *mqlCertificate) policyIdentifier() ([]any, error) {
	if err := s.getGoCert(); err != nil {
		return nil, err
	}

	cert := s.cert.Data
	res := []any{}
	for i := range cert.PolicyIdentifiers {
		res = append(res, cert.PolicyIdentifiers[i].String())
	}
	return res, nil
}

func (s *mqlCertificate) signingAlgorithm() (string, error) {
	return "", s.getGoCert()
}

func (s *mqlCertificate) signature() (string, error) {
	// TODO: return bytes
	return "", s.getGoCert()
}

func (s *mqlCertificate) crlDistributionPoints() ([]any, error) {
	return nil, s.getGoCert()
}

func (s *mqlCertificate) ocspServer() ([]any, error) {
	return nil, s.getGoCert()
}

func (s *mqlCertificate) issuingCertificateUrl() ([]any, error) {
	return nil, s.getGoCert()
}

// A certificate parsed from PEM rather than served over a connection has no
// revocation check behind it, so all three fields report that nothing was
// determined. The tls resource populates them directly when it builds a
// certificate from a chain it checked.
func (s *mqlCertificate) isRevoked() (bool, error) {
	s.IsRevoked.State = plugin.StateIsSet | plugin.StateIsNull
	return false, nil
}

func (s *mqlCertificate) revokedAt() (*time.Time, error) {
	s.RevokedAt.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (s *mqlCertificate) revocationChecked() (bool, error) {
	s.RevocationChecked.State = plugin.StateIsSet | plugin.StateIsNull
	return false, nil
}

func (s *mqlCertificate) isVerified() (bool, error) {
	return false, nil
}

func (s *mqlCertificate) publicKeyAlgorithm() (string, error) {
	return "", s.getGoCert()
}

func (s *mqlCertificate) publicKeyBits() (int64, error) {
	return 0, s.getGoCert()
}

func (s *mqlCertificate) publicKeyCurve() (string, error) {
	return "", s.getGoCert()
}

func (s *mqlCertificate) isExpired() (bool, error) {
	return false, s.getGoCert()
}

func (s *mqlCertificate) hasSCTs() (bool, error) {
	return false, s.getGoCert()
}

func (s *mqlCertificate) maxPathLen() (int64, error) {
	return 0, s.getGoCert()
}

func (r *mqlPkixName) id() (string, error) {
	return r.Id.Data, nil
}

func (r *mqlPkixExtension) id() (string, error) {
	return r.Identifier.Data, nil
}

func (r *mqlPkixSanExtension) id() (string, error) {
	return r.Extension.Data.Identifier.Data, nil
}
