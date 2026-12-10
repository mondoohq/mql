// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"

	"github.com/shadowscatcher/shodan/models"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
)

// buildTlsResource takes the SSL/TLS data Shodan emits for a single banner and
// produces a `shodan.host.tls` resource (with its certificate sub-resource
// attached). The transport is part of the cache key: a host can serve TLS on
// TCP and DTLS or QUIC on UDP behind the same port number.
func buildTlsResource(runtime *plugin.Runtime, ip string, port int, transport string, ssl *models.SSL) (*mqlShodanHostTls, error) {
	if ssl == nil {
		return nil, nil
	}

	versions := convert.SliceAnyToInterface(ssl.Versions)
	supported := make([]any, 0, len(ssl.Versions))
	for _, v := range ssl.Versions {
		// Shodan emits "TLSv1.2" for supported and "-TLSv1.0" for unsupported
		// versions. We want a clean list of supported versions.
		if !strings.HasPrefix(v, "-") {
			supported = append(supported, v)
		}
	}

	negotiates := func(needle string) bool {
		for _, v := range ssl.Versions {
			if strings.EqualFold(v, needle) {
				return true
			}
		}
		return false
	}

	sslv2 := negotiates("SSLv2")
	sslv3 := negotiates("SSLv3")
	tlsv10 := negotiates("TLSv1") || negotiates("TLSv1.0")
	tlsv11 := negotiates("TLSv1.1")
	tlsv12 := negotiates("TLSv1.2")
	tlsv13 := negotiates("TLSv1.3")
	hasInsecureProto := sslv2 || sslv3 || tlsv10 || tlsv11

	// SSL.Cert is a value type (not a pointer), so &ssl.Cert is always non-nil.
	// Banners with no parsed certificate (e.g. plaintext-on-TLS-port probes) leave
	// it zero-valued — skip building a phantom cert full of empty strings.
	var cert *mqlShodanHostCert
	if !isEmptySslCert(&ssl.Cert) {
		c, err := buildCertResource(runtime, ip, port, transport, &ssl.Cert, ssl.Chain)
		if err != nil {
			return nil, err
		}
		cert = c
	}

	res, err := CreateResource(runtime, "shodan.host.tls", map[string]*llx.RawData{
		"__id":                llx.StringData(fmt.Sprintf("shodan.host.tls/%s/%d/%s", ip, port, transport)),
		"ip":                  llx.StringData(ip),
		"port":                llx.IntData(int64(port)),
		"versions":            llx.ArrayData(versions, types.String),
		"supportedVersions":   llx.ArrayData(supported, types.String),
		"sslv2":               llx.BoolData(sslv2),
		"sslv3":               llx.BoolData(sslv3),
		"tlsv10":              llx.BoolData(tlsv10),
		"tlsv11":              llx.BoolData(tlsv11),
		"tlsv12":              llx.BoolData(tlsv12),
		"tlsv13":              llx.BoolData(tlsv13),
		"hasInsecureProtocol": llx.BoolData(hasInsecureProto),
		"alpn":                llx.ArrayData(convert.SliceAnyToInterface(ssl.Alpn), types.String),
		"cipherName":          llx.StringData(ssl.Cipher.Name),
		"cipherBits":          llx.IntData(int64(ssl.Cipher.Bits)),
		"cipherVersion":       llx.StringData(ssl.Cipher.Version),
		"hasWeakCipher":       llx.BoolData(isWeakCipher(ssl.Cipher.Name, ssl.Cipher.Bits)),
		"cert":                optionalResource(cert),
		"chain":               llx.ArrayData(convert.SliceAnyToInterface(ssl.Chain), types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlShodanHostTls), nil
}

// weakCipherPatterns lists substrings of cipher names commonly considered weak
// or broken. Matches case-insensitive. PSK is intentionally omitted because it
// is a key-exchange mechanism (legitimate in IoT and private-network TLS), not
// a broken primitive — narrow PSK_WITH_NULL/PSK_WITH_RC4 combinations are
// caught by the NULL/RC4 patterns below.
var weakCipherPatterns = []string{
	"NULL", "EXPORT", "ANON", "RC4", "DES", "3DES", "IDEA", "MD5",
}

func isWeakCipher(name string, bits int) bool {
	if name == "" {
		return false
	}
	upper := strings.ToUpper(name)
	for _, p := range weakCipherPatterns {
		if strings.Contains(upper, p) {
			return true
		}
	}
	if bits > 0 && bits < 128 {
		return true
	}
	return false
}

// isEmptySslCert reports whether the cert struct carries no parsed X.509 data.
// Shodan emits an empty cert object when the SSL probe didn't return one, so we
// use this to avoid creating a phantom resource full of empty strings.
func isEmptySslCert(cert *models.SslCert) bool {
	if cert == nil {
		return true
	}
	return cert.Subject.CN == "" &&
		cert.Issuer.CN == "" &&
		cert.Fingerprint.SHA256 == "" &&
		cert.Fingerprint.SHA1 == "" &&
		cert.Issued == "" &&
		cert.Expires == ""
}

// buildCertResource extracts the X.509 details Shodan publishes for a banner.
// The chain supplies the certificate itself, matched by its SHA256
// fingerprint.
func buildCertResource(runtime *plugin.Runtime, ip string, port int, transport string, cert *models.SslCert, chain []string) (*mqlShodanHostCert, error) {
	if cert == nil {
		return nil, nil
	}

	issued := optionalShodanTime(cert.Issued)
	expires := optionalShodanTime(cert.Expires)

	subjectCN := cert.Subject.CN
	subjectO := cert.Subject.O
	issuerCN := cert.Issuer.CN
	issuerO := cert.Issuer.O

	leafPEM, leaf := chainCertificate(chain, cert.Fingerprint.SHA256)
	var selfSigned bool
	if leaf != nil {
		selfSigned = isSelfSigned(leaf)
	} else {
		// Shodan publishes only the CN and O of subject and issuer, so without
		// the certificate this compares those.
		selfSigned = subjectCN != "" && subjectCN == issuerCN && subjectO == issuerO
	}

	res, err := CreateResource(runtime, "shodan.host.cert", map[string]*llx.RawData{
		"__id":              llx.StringData(fmt.Sprintf("shodan.host.cert/%s/%d/%s/%s", ip, port, transport, cert.Fingerprint.SHA256)),
		"fingerprintSha256": llx.StringData(cert.Fingerprint.SHA256),
		"fingerprintSha1":   llx.StringData(cert.Fingerprint.SHA1),
		"expired":           llx.BoolData(cert.Expired),
		"issued":            issued,
		"expires":           expires,
		"subjectCN":         llx.StringData(subjectCN),
		"subjectO":          llx.StringData(subjectO),
		"issuerCN":          llx.StringData(issuerCN),
		"issuerO":           llx.StringData(issuerO),
		"sigAlg":            llx.StringData(cert.SigAlg),
		"pubkeyType":        llx.StringData(cert.Pubkey.Type),
		"pubkeyBits":        llx.IntData(int64(cert.Pubkey.Bits)),
		"serial":            llx.StringData(cert.Serial.String()),
		"version":           llx.IntData(int64(cert.Version)),
		"selfSigned":        llx.BoolData(selfSigned),
	})
	if err != nil {
		return nil, err
	}
	c := res.(*mqlShodanHostCert)
	c.leafPEM = leafPEM
	return c, nil
}

type mqlShodanHostCertInternal struct {
	// leafPEM is the chain entry matching the certificate's SHA256 fingerprint
	leafPEM string
}

// chainCertificate returns the PEM block from chain whose DER encoding has
// the given SHA256 fingerprint, and the parsed certificate when it parses.
// It returns an empty string when the fingerprint is empty or no entry
// matches.
func chainCertificate(chain []string, fingerprintSha256 string) (string, *x509.Certificate) {
	want := strings.ToLower(strings.ReplaceAll(fingerprintSha256, ":", ""))
	if want == "" {
		return "", nil
	}
	for _, entry := range chain {
		data := []byte(entry)
		for len(data) > 0 {
			var block *pem.Block
			block, data = pem.Decode(data)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			sum := sha256.Sum256(block.Bytes)
			if hex.EncodeToString(sum[:]) != want {
				continue
			}
			pemStr := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}))
			parsed, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return pemStr, nil
			}
			return pemStr, parsed
		}
	}
	return "", nil
}

// isSelfSigned reports whether the certificate's subject equals its issuer
// and its signature verifies with its own public key. A signature Go cannot
// check leaves the decision to the names and key identifiers: one it refuses
// as insecure (MD5 or SHA-1 based, common on devices), and one it does not
// implement (SLH-DSA, composite ML-DSA, Ed448). When both key identifiers are
// present they must match, so a certificate issued by another key under the
// same name is still not self-signed.
func isSelfSigned(cert *x509.Certificate) bool {
	if !bytes.Equal(cert.RawSubject, cert.RawIssuer) {
		return false
	}
	err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature)
	if err == nil {
		return true
	}
	var insecure x509.InsecureAlgorithmError
	if !errors.As(err, &insecure) && !errors.Is(err, x509.ErrUnsupportedAlgorithm) {
		return false
	}
	if len(cert.AuthorityKeyId) > 0 && len(cert.SubjectKeyId) > 0 {
		return bytes.Equal(cert.AuthorityKeyId, cert.SubjectKeyId)
	}
	return true
}

// sharedCertificates parses a PEM bundle into network.certificate resources.
// Blocks that do not parse as X.509 are skipped.
func sharedCertificates(runtime *plugin.Runtime, pemBundle string) ([]any, error) {
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(pemBundle),
	})
	if err != nil {
		return nil, err
	}
	list, err := runtime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate list type")
	}
	return items, nil
}

func (r *mqlShodanHostTls) certificates() ([]any, error) {
	bundle := joinPEMChain(r.Chain.Data)
	if bundle == "" {
		return []any{}, nil
	}
	return sharedCertificates(r.MqlRuntime, bundle)
}

// joinPEMChain concatenates the chain entries into one PEM bundle.
func joinPEMChain(chain []any) string {
	var b strings.Builder
	for _, entry := range chain {
		s, ok := entry.(string)
		if !ok || strings.TrimSpace(s) == "" {
			continue
		}
		b.WriteString(strings.TrimSpace(s))
		b.WriteString("\n")
	}
	return b.String()
}

func (r *mqlShodanHostCert) certificate() (plugin.Resource, error) {
	if r.leafPEM == "" {
		r.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	items, err := sharedCertificates(r.MqlRuntime, r.leafPEM)
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		r.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cert, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate resource type")
	}
	return cert, nil
}
