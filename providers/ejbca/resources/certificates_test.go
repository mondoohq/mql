// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func certificateByUsername(t *testing.T, root *mqlEjbca, username string) *mqlEjbcaCertificate {
	t.Helper()
	certs := root.GetCertificates()
	require.NoError(t, certs.Error)
	for _, item := range certs.Data {
		if c := item.(*mqlEjbcaCertificate); c.GetUsername().Data == username {
			return c
		}
	}
	t.Fatalf("no certificate of %q", username)
	return nil
}

func TestCertificates(t *testing.T) {
	var requests []string
	root := fixtureRoot(t, &requests)
	certs := root.GetCertificates()
	require.NoError(t, certs.Error)
	require.Len(t, certs.Data, 5)

	// Measured: the active certificate with alternative names. openssl
	// prints the same serial for the certificate in the end entity's
	// keystore.
	web := certificateByUsername(t, root, "web01")
	assert.Equal(t, "76b6a62ae5dbf04441633b9dedd02eed20a1806e", web.GetFingerprint().Data)
	assert.Equal(t, "34E105C91C31A4714BC78C3960A23CE8CD252525", web.GetSerialNumber().Data)
	assert.Equal(t, "CN=web01.example.com,O=Example Org,C=DE", web.GetSubjectDn().Data)
	assert.Equal(t, "CN=Example Issuing CA,O=Example Org,C=DE", web.GetIssuerDn().Data)
	assert.Equal(t, "dNSName=web01.example.com, dNSName=www.example.com", web.GetSubjectAltName().Data)
	assert.Equal(t, "active", web.GetStatus().Data)
	assert.False(t, web.GetRevoked().Data)
	assert.Equal(t, "endEntity", web.GetType().Data)
	assert.Equal(t, time.UnixMilli(1798126371000).UTC(), *web.GetNotBefore().Data)
	assert.Equal(t, time.UnixMilli(1861198370000).UTC(), *web.GetNotAfter().Data)
	assert.Equal(t, "a5f47cc09d02d854682952c84f191cbd67dc8355", web.GetSubjectKeyId().Data)
	assert.Equal(t, time.UnixMilli(1798126409657).UTC(), *web.GetUpdatedAt().Data)
	assert.Equal(t, "EMPTY", web.GetEndEntityProfileName().Data)
	// Not revoked: null, not 1970 and not an empty reason.
	assert.Nil(t, web.GetRevokedAt().Data)
	assert.True(t, web.GetRevocationReason().IsNull())

	// Measured: revoked with `ra revokeendentity -r 1`.
	db := certificateByUsername(t, root, "db01")
	assert.Equal(t, "revoked", db.GetStatus().Data)
	assert.True(t, db.GetRevoked().Data)
	assert.Equal(t, "keyCompromise", db.GetRevocationReason().Data)
	assert.Equal(t, time.Date(2026, 12, 24, 15, 33, 52, 611000000, time.UTC), *db.GetRevokedAt().Data)
	assert.True(t, db.GetSubjectAltName().IsNull())
	// EJBCA drops the leading zero of a serial number.
	assert.Equal(t, "5857D44755E2D992F2F233B4E6012769DFA25B8", db.GetSerialNumber().Data)

	// Measured: the certificate of a CA has no profiles.
	ca := web.GetCertificateAuthority()
	require.NoError(t, ca.Error)
	require.NotNil(t, ca.Data)
	assert.Equal(t, "ExampleIssuingCA", ca.Data.GetName().Data)
	own := ca.Data.GetCertificate()
	require.NoError(t, own.Error)
	assert.Equal(t, "SYSTEMCA", own.Data.GetUsername().Data)
	assert.True(t, own.Data.GetEndEntityProfileName().IsNull())
	profile := own.Data.GetCertificateProfile()
	require.NoError(t, profile.Error)
	assert.Nil(t, profile.Data)

	// Every list and reference above came from one search and one CA list.
	searches, lists := 0, 0
	for _, r := range requests {
		switch {
		case strings.HasSuffix(r, "/v2/certificate/search"):
			searches++
		case strings.HasSuffix(r, "/v1/ca"):
			lists++
		}
	}
	assert.Equal(t, 1, searches)
	assert.Equal(t, 1, lists)
}

// Synthetic: a certificate whose issuer is not among the CAs the roles show.
func TestCertificateOfUnknownIssuer(t *testing.T) {
	rt := fixtureRuntime(t, nil)
	c, err := newCertificate(rt, &certificateRecord{
		Fingerprint: "00ff", IssuerDN: "CN=Somewhere Else", Status: certStatusActive, Type: certTypeEndEntity,
		RevocationDate: -1, RevocationReason: -1,
	})
	require.NoError(t, err)
	ca := c.(*mqlEjbcaCertificate).GetCertificateAuthority()
	require.NoError(t, ca.Error)
	assert.Nil(t, ca.Data)
}

func TestCertificateProfiles(t *testing.T) {
	var requests []string
	root := fixtureRoot(t, &requests)
	profiles := root.GetCertificateProfiles()
	require.NoError(t, profiles.Error)
	// The fixture's end entity certificates all name ENDUSER.
	require.Len(t, profiles.Data, 1)
	assert.Equal(t, "ENDUSER", profiles.Data[0].(*mqlEjbcaCertificateProfile).GetName().Data)
	// The certificate's reference is the same resource as the list entry.
	ref := certificateByUsername(t, root, "web01").GetCertificateProfile()
	require.NoError(t, ref.Error)
	assert.Same(t, profiles.Data[0], ref.Data)

	// Measured: the SERVER profile the container ships with.
	server, err := newCertificateProfile(root.MqlRuntime, "SERVER")
	require.NoError(t, err)
	assert.Equal(t, "2y", server.GetValidity().Data)
	assert.Equal(t, []any{"digitalSignature", "keyEncipherment"}, server.GetKeyUsages().Data)
	assert.Equal(t, []any{"1.3.6.1.5.5.7.3.1"}, server.GetExtendedKeyUsages().Data)
	assert.Equal(t, []any{"ANY_CA"}, server.GetCertificateAuthorityNames().Data)
	assert.Equal(t, []any{"ANY_EC_CURVE"}, server.GetEcCurves().Data)
	assert.Contains(t, server.GetKeyAlgorithms().Data, "RSA")
	assert.Contains(t, server.GetKeyAlgorithms().Data, "ML-DSA-65")
	// The stock profile accepts 1024 bit keys.
	assert.Contains(t, server.GetKeySizesBits().Data, int64(1024))
	assert.Contains(t, server.GetKeySizesBits().Data, int64(4096))
	// Measured: EJBCA Community container, 2026-12-25. The SERVER profile names
	// ANY_CA, and certificateAuthorities returned both CAs of the instance.
	all := root.GetCertificateAuthorities()
	require.NoError(t, all.Error)
	require.NotEmpty(t, all.Data)
	assert.Equal(t, all.Data, server.GetCertificateAuthorities().Data)

	profileRequests := 0
	for _, r := range requests {
		if strings.HasSuffix(r, "/v2/certificate/profile/SERVER") {
			profileRequests++
		}
	}
	assert.Equal(t, 1, profileRequests)

	// Measured: a name EJBCA does not know answers 400; the field has the
	// error, not an empty value.
	gone, err := newCertificateProfile(root.MqlRuntime, "NOPE")
	require.NoError(t, err)
	assert.ErrorContains(t, gone.GetValidity().Error, "unknown certificate profile")
}

func fixtureRecords(t *testing.T) map[string]certificateRecord {
	t.Helper()
	raw, err := os.ReadFile("testdata/certificate-search.json")
	require.NoError(t, err)
	var res struct {
		Certificates []certificateRecord `json:"certificates"`
	}
	require.NoError(t, json.Unmarshal(raw, &res))
	out := map[string]certificateRecord{}
	for _, rec := range res.Certificates {
		out[rec.SubjectDN] = rec
	}
	return out
}

func TestDecodeCertificate(t *testing.T) {
	// Measured: for the same certificate openssl prints an RSA 2048 key, the
	// SHA-256 fingerprint 7B:56:45:94:... and, over the public key, the
	// SHA-256 c355237726a2...
	rec := fixtureRecords(t)["CN=web01.example.com,O=Example Org,C=DE"]
	der, err := decodeCertificate(rec.Base64Cert)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	assert.Equal(t, "web01.example.com", cert.Subject.CommonName)
	assert.Equal(t, []string{"web01.example.com", "www.example.com"}, cert.DNSNames)
	assert.Equal(t, 2048, cert.PublicKey.(*rsa.PublicKey).N.BitLen())
	sum := sha256.Sum256(der)
	assert.Equal(t, "7b56459449e6b43e7d6c180c956bf9b333c85a389bc1b4fcd129b48472599432", hex.EncodeToString(sum[:]))
	spki := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	assert.Equal(t, "c355237726a284ef2a76d5b0ca47a0afe870826badabbcf91e480299b555bb0d", hex.EncodeToString(spki[:]))

	// Synthetic: the same certificate encoded once, and text that is none.
	inner, err := base64.StdEncoding.DecodeString(rec.Base64Cert)
	require.NoError(t, err)
	again, err := decodeCertificate(string(inner))
	require.NoError(t, err)
	assert.Equal(t, der, again)
	_, err = decodeCertificate("not base64 !!")
	assert.Error(t, err)
	_, err = decodeCertificate("")
	assert.Error(t, err)
}

func TestCertificateStatusAndType(t *testing.T) {
	// Measured: 20 for an active and 40 for a revoked certificate; 1 for an
	// end entity and 8 for a root CA.
	assert.Equal(t, "active", certificateStatus(20))
	assert.Equal(t, "revoked", certificateStatus(40))
	assert.Equal(t, "endEntity", certificateType(1))
	assert.Equal(t, "rootCa", certificateType(8))
	// Documented: the other values of EJBCA's CertificateConstants.
	assert.Equal(t, "inactive", certificateStatus(10))
	assert.Equal(t, "rolloverPending", certificateStatus(11))
	assert.Equal(t, "notifiedAboutExpiration", certificateStatus(21))
	assert.Equal(t, "archived", certificateStatus(60))
	assert.Equal(t, "subCa", certificateType(2))
	// Synthetic: a value this code does not know keeps its number.
	assert.Equal(t, "unknown (99)", certificateStatus(99))
	assert.Equal(t, "unknown (0)", certificateType(0))
}

func TestRevocationReason(t *testing.T) {
	// Measured: 1 after a revocation for key compromise, -1 otherwise.
	name, ok := revocationReason(1)
	assert.True(t, ok)
	assert.Equal(t, "keyCompromise", name)
	_, ok = revocationReason(-1)
	assert.False(t, ok)
	// Documented: RFC 5280, section 5.3.1. Code 7 is not assigned.
	name, ok = revocationReason(0)
	assert.True(t, ok)
	assert.Equal(t, "unspecified", name)
	name, _ = revocationReason(6)
	assert.Equal(t, "certificateHold", name)
	name, _ = revocationReason(10)
	assert.Equal(t, "aACompromise", name)
	name, ok = revocationReason(7)
	assert.True(t, ok)
	assert.Equal(t, "unknown (7)", name)
}

func TestKeyUsageName(t *testing.T) {
	// Measured: the ENDUSER profile lists 0, 1, 2, and openssl prints
	// "Digital Signature, Non Repudiation, Key Encipherment" for a
	// certificate issued with it.
	assert.Equal(t, "digitalSignature", keyUsageName(0))
	assert.Equal(t, "nonRepudiation", keyUsageName(1))
	assert.Equal(t, "keyEncipherment", keyUsageName(2))
	// Documented: RFC 5280, section 4.2.1.3.
	assert.Equal(t, "keyCertSign", keyUsageName(5))
	assert.Equal(t, "decipherOnly", keyUsageName(8))
	// Synthetic.
	assert.Equal(t, "unknown (9)", keyUsageName(9))
	assert.Equal(t, "unknown (-1)", keyUsageName(-1))
}

func TestParseCRL(t *testing.T) {
	// Synthetic: answers without a usable CRL.
	_, err := parseCRL("")
	assert.ErrorIs(t, err, errNoCRL)
	_, err = parseCRL("  \n")
	assert.ErrorIs(t, err, errNoCRL)
	_, err = parseCRL("AAAA")
	require.Error(t, err)
	assert.NotErrorIs(t, err, errNoCRL)
}

// Synthetic: a profile that names CAs; the profiles measured all name ANY_CA.
func TestCasNamed(t *testing.T) {
	root := fixtureRoot(t, nil)
	all := root.GetCertificateAuthorities()
	require.NoError(t, all.Error)
	require.GreaterOrEqual(t, len(all.Data), 2)
	first := all.Data[0].(*mqlEjbcaCertificateAuthority)

	assert.Equal(t, []any{first}, casNamed([]string{"Not Shown CA", first.Name.Data}, all.Data))
	assert.Empty(t, casNamed([]string{"Not Shown CA"}, all.Data))
	assert.Empty(t, casNamed(nil, all.Data))
	assert.Equal(t, all.Data, casNamed([]string{anyCA}, all.Data))
}
