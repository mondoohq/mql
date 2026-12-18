// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestOriginCACertificates(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc("/certificates", func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		assert.Equal(t, testZoneID, r.URL.Query().Get("zone_id"))
		if page := r.URL.Query().Get("page"); page != "" && page != "1" {
			jsonResponse(w, `{"result":[],"success":true,"errors":[],"messages":[]}`)
			return
		}
		jsonResponse(w, loadFixture("origin_ca_certificates"))
	})

	result, err := zone.originCACertificates()
	require.NoError(t, err)
	require.Len(t, result, 2)

	// Synthetic: an active certificate; the API omits revoked_at, so revokedAt is null, not year 1.
	cert := result[0].(*mqlCloudflareZoneOriginCACertificate)
	assert.Equal(t, "origincert-001", cert.Id.Data)
	assert.Equal(t, "origin-rsa", cert.RequestType.Data)
	assert.Equal(t, int64(5475), cert.RequestValidity.Data)
	assert.Len(t, cert.Hostnames.Data, 2)
	assert.False(t, cert.ExpiresAt.Data.IsZero())
	assert.Nil(t, cert.RevokedAt.Data)

	// Synthetic: a revoked certificate; no live account showed one.
	revoked := result[1].(*mqlCloudflareZoneOriginCACertificate)
	assert.Equal(t, "origincert-002", revoked.Id.Data)
	require.NotNil(t, revoked.RevokedAt.Data)
	assert.Equal(t, time.Date(2026, 10, 15, 8, 30, 0, 0, time.UTC), revoked.RevokedAt.Data.UTC())

	// The PEM each record carries is kept for certificate().
	assert.Equal(t, "-----BEGIN CERTIFICATE-----\nMIIBkTCB...\n-----END CERTIFICATE-----", cert.cachePem)
}

func TestCustomCertificates(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/custom_certificates", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		if page := r.URL.Query().Get("page"); page != "" && page != "1" {
			jsonResponse(w, `{"result":[],"success":true,"errors":[],"messages":[]}`)
			return
		}
		jsonResponse(w, loadFixture("custom_certificates"))
	})

	result, err := zone.customCertificates()
	require.NoError(t, err)
	require.Len(t, result, 2)

	c1 := result[0].(*mqlCloudflareZoneCustomCertificate)
	assert.Equal(t, "cust-cert-001", c1.Id.Data)
	assert.Equal(t, []any{"www.example.com", "example.com"}, c1.Hosts.Data)
	assert.Equal(t, "DigiCert Inc", c1.Issuer.Data)
	assert.Equal(t, "SHA256WithRSAEncryption", c1.Signature.Data)
	assert.Equal(t, "active", c1.Status.Data)
	assert.Equal(t, "ubiquitous", c1.BundleMethod.Data)
	assert.Equal(t, int64(10), c1.Priority.Data)
	assert.False(t, c1.ExpiresAt.Data.IsZero())

	c2 := result[1].(*mqlCloudflareZoneCustomCertificate)
	assert.Equal(t, "expired", c2.Status.Data, "fixture has an expired cert that must surface as such")
}

func TestCertificatePacks(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/ssl/certificate_packs", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		// The v0 SDK adds ?status=all — verify the test handler sees it
		assert.Equal(t, "all", r.URL.Query().Get("status"))
		jsonResponse(w, loadFixture("certificate_packs"))
	})

	result, err := zone.certificatePacks()
	require.NoError(t, err)
	require.Len(t, result, 2)

	p1 := result[0].(*mqlCloudflareZoneCertificatePack)
	assert.Equal(t, "pack-001", p1.Id.Data)
	assert.Equal(t, "advanced", p1.Type.Data)
	assert.Equal(t, []any{"example.com", "*.example.com"}, p1.Hosts.Data)
	assert.Equal(t, "active", p1.Status.Data)
	assert.Equal(t, "txt", p1.ValidationMethod.Data)
	assert.Equal(t, int64(90), p1.ValidityDays.Data)
	assert.Equal(t, "lets_encrypt", p1.CertificateAuthority.Data)

	p2 := result[1].(*mqlCloudflareZoneCertificatePack)
	assert.Equal(t, "pack-002", p2.Id.Data)
	assert.Equal(t, "pending_validation", p2.Status.Data)
	assert.Equal(t, "google", p2.CertificateAuthority.Data)
}

// Synthetic: an active pack whose primary certificate is listed, a pending
// pack whose primary certificate is not among its certificates and that
// reports validation errors, and a pack naming no primary certificate; no
// live account was checked.
func TestCertificatePackExpiryAndValidationErrors(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/ssl/certificate_packs", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, `{"success":true,"result":[
			{"id":"pack-a","type":"advanced","status":"active","primary_certificate":"cert-2",
			 "certificates":[
			   {"id":"cert-1","expires_on":"2027-01-01T00:00:00Z","signature":"ECDSAWithSHA256"},
			   {"id":"cert-2","expires_on":"2027-06-30T12:00:00Z","signature":"SHA256WithRSA"}]},
			{"id":"pack-b","type":"advanced","status":"pending_validation","primary_certificate":"cert-9",
			 "certificates":[{"id":"cert-3","expires_on":"2027-01-01T00:00:00Z"}],
			 "validation_errors":[{"message":"CAA record prevents issuance"},{"message":"TXT record not found"}]},
			{"id":"pack-c","type":"universal","status":"initializing","certificates":[]}
		],"result_info":{"page":1,"total_pages":1}}`)
	})

	result, err := zone.certificatePacks()
	require.NoError(t, err)
	require.Len(t, result, 3)

	a := result[0].(*mqlCloudflareZoneCertificatePack)
	require.False(t, a.ExpiresOn.IsNull())
	assert.Equal(t, time.Date(2027, 6, 30, 12, 0, 0, 0, time.UTC), a.ExpiresOn.Data.UTC(), "expiry comes from the primary certificate, not the first")
	assert.Equal(t, []any{}, a.ValidationErrors.Data)
	assert.Equal(t, []any{"ECDSAWithSHA256", "SHA256WithRSA"}, a.Signatures.Data, "one signature per certificate, in API order")

	b := result[1].(*mqlCloudflareZoneCertificatePack)
	assert.True(t, b.ExpiresOn.IsNull(), "a primary certificate missing from the list reads null")
	assert.Equal(t, []any{"CAA record prevents issuance", "TXT record not found"}, b.ValidationErrors.Data)

	c := result[2].(*mqlCloudflareZoneCertificatePack)
	assert.True(t, c.ExpiresOn.IsNull())
	assert.Equal(t, []any{}, c.Signatures.Data, "a pack with no certificates has no signatures")
}

func TestRawID(t *testing.T) {
	// Synthetic: string, numeric, null and absent ids; no live account was
	// checked.
	assert.Equal(t, "cert-1", rawID([]byte(`"cert-1"`)))
	assert.Equal(t, "12345", rawID([]byte(`12345`)))
	assert.Equal(t, "", rawID([]byte(`null`)))
	assert.Equal(t, "", rawID(nil))
}

func TestMtlsCertificates(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/mtls_certificates", testAccountID), func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		jsonResponse(w, loadFixture("mtls_certificates"))
	})

	result, err := zone.mtlsCertificates()
	require.NoError(t, err)
	require.Len(t, result, 1)

	cert := result[0].(*mqlCloudflareMtlsCertificate)
	assert.Equal(t, "mtls-001", cert.Id.Data)
	assert.Equal(t, "API Client Cert", cert.Name.Data)
	assert.Equal(t, "CN=My CA", cert.Issuer.Data)
	assert.Equal(t, "SHA256WithRSA", cert.Signature.Data)
	assert.Equal(t, "1234567890ABCDEF", cert.SerialNumber.Data)
	assert.True(t, cert.Ca.Data)
	assert.False(t, cert.ExpiresAt.Data.IsZero())
	assert.Equal(t, "custom", cert.Type.Data)
	assert.Equal(t, "-----BEGIN CERTIFICATE-----\nMIIDmDCC\n-----END CERTIFICATE-----", cert.cachePem)
}

func TestCustomHostnames(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/custom_hostnames", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		if page := r.URL.Query().Get("page"); page != "" && page != "1" {
			jsonResponse(w, `{"result":[],"success":true,"errors":[],"messages":[]}`)
			return
		}
		jsonResponse(w, loadFixture("custom_hostnames"))
	})

	result, err := zone.customHostnames()
	require.NoError(t, err)
	require.Len(t, result, 1)

	ch := result[0].(*mqlCloudflareZoneCustomHostname)
	assert.Equal(t, "ch-001", ch.Id.Data)
	assert.Equal(t, "app.customer.com", ch.Hostname.Data)
	assert.Equal(t, "origin.example.com", ch.CustomOriginServer.Data)
	assert.Equal(t, "active", ch.Status.Data)
	assert.Equal(t, "active", ch.SslStatus.Data)
	assert.Equal(t, "http", ch.SslMethod.Data)
	assert.Equal(t, "dv", ch.SslType.Data)
}

func TestCustomHostnames_nilSSL(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/custom_hostnames", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		if page := r.URL.Query().Get("page"); page != "" && page != "1" {
			jsonResponse(w, `{"result":[],"success":true,"errors":[],"messages":[]}`)
			return
		}
		jsonResponse(w, `{
			"success": true,
			"result": [{
				"id": "ch-002",
				"hostname": "nossl.example.com",
				"status": "pending",
				"created_at": "2024-01-01T00:00:00Z"
			}],
			"result_info": {"page":1,"per_page":25,"total_pages":1,"count":1,"total_count":1}
		}`)
	})

	result, err := zone.customHostnames()
	require.NoError(t, err)
	require.Len(t, result, 1)

	ch := result[0].(*mqlCloudflareZoneCustomHostname)
	assert.Equal(t, "", ch.SslStatus.Data)
	assert.Equal(t, "", ch.SslMethod.Data)
	assert.Equal(t, "", ch.SslType.Data)
}

// selfSignedDER returns the DER of a throwaway self-signed ECDSA certificate.
func selfSignedDER(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mql test"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(0, 0).Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

func TestCertificatePEM(t *testing.T) {
	der := selfSignedDER(t)
	pemData := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	t.Run("PEM passes through with a trailing newline", func(t *testing.T) {
		// Synthetic: a PEM bundle surrounded by whitespace.
		out, err := certificatePEM("\n  " + strings.TrimSpace(pemData) + "  \n")
		require.NoError(t, err)
		assert.Equal(t, pemData, out)
	})

	t.Run("bare base64 DER is wrapped in a PEM block", func(t *testing.T) {
		// Synthetic: the certificate body without PEM armor, as SAML metadata
		// carries it.
		out, err := certificatePEM(base64.StdEncoding.EncodeToString(der))
		require.NoError(t, err)
		block, rest := pem.Decode([]byte(out))
		require.NotNil(t, block)
		assert.Equal(t, "CERTIFICATE", block.Type)
		assert.Equal(t, der, block.Bytes)
		assert.Empty(t, strings.TrimSpace(string(rest)))
	})

	t.Run("base64 folded across lines is joined", func(t *testing.T) {
		// Synthetic: base64 wrapped at 64 columns.
		b64 := base64.StdEncoding.EncodeToString(der)
		var folded strings.Builder
		for i := 0; i < len(b64); i += 64 {
			folded.WriteString(b64[i:min(i+64, len(b64))])
			folded.WriteString("\n")
		}
		out, err := certificatePEM(folded.String())
		require.NoError(t, err)
		block, _ := pem.Decode([]byte(out))
		require.NotNil(t, block)
		assert.Equal(t, der, block.Bytes)
	})

	t.Run("empty data yields an empty bundle", func(t *testing.T) {
		// Synthetic: an identity provider that is not SAML-based.
		out, err := certificatePEM(" \n\t")
		require.NoError(t, err)
		assert.Equal(t, "", out)
	})

	t.Run("data that is neither PEM nor base64 is an error", func(t *testing.T) {
		// Synthetic: no target showed this.
		_, err := certificatePEM("not a certificate!")
		require.Error(t, err)
	})
}

func TestCertificateResourcesMalformedAndEmpty(t *testing.T) {
	env := setupTestEnv(t)

	// Synthetic: undecodable data is a classified error, never an empty list
	// that reads as "no certificate".
	_, err := certificateResources(env.Runtime, "not a certificate!")
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrMalformedData))

	list, err := certificateResources(env.Runtime, "")
	require.NoError(t, err)
	assert.Equal(t, []any{}, list)

	cert, err := firstCertificate(env.Runtime, "")
	require.NoError(t, err)
	assert.Nil(t, cert)
}

func TestOriginCACertificateWithoutPemIsNull(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	// Synthetic: a record without a certificate; no live account showed this.
	env.Mux.HandleFunc("/certificates", func(w http.ResponseWriter, r *http.Request) {
		if page := r.URL.Query().Get("page"); page != "" && page != "1" {
			jsonResponse(w, `{"result":[],"success":true,"errors":[],"messages":[]}`)
			return
		}
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":[{"id":"origincert-nopem","request_type":"origin-ecc"}],
			"result_info":{"page":1,"per_page":25,"total_pages":1,"count":1,"total_count":1}}`)
	})

	result, err := zone.originCACertificates()
	require.NoError(t, err)
	require.Len(t, result, 1)

	cert := result[0].(*mqlCloudflareZoneOriginCACertificate)
	res, err := cert.certificate()
	require.NoError(t, err)
	assert.Nil(t, res)
	assert.True(t, cert.Certificate.IsNull())
}

func TestCustomTrustStores(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	// Synthetic: field names and status values follow the API schema; no live
	// zone with Advanced Certificate Manager was read.
	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/acm/custom_trust_store", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.MethodGet, r.Method)
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":[
			{"id":"cts-1","certificate":"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
			 "issuer":"Example Internal Root CA","signature":"SHA256WithRSA","status":"active",
			 "expires_on":"2031-05-01T00:00:00Z","uploaded_on":"2026-05-01T10:00:00Z","updated_at":"2026-05-02T10:00:00Z"},
			{"id":"cts-2","issuer":"Pending CA","signature":"ECDSAWithSHA384","status":"pending_deployment"}
		],"result_info":{"page":1,"per_page":20,"total_pages":1,"count":2,"total_count":2}}`)
	})

	result, err := zone.customTrustStores()
	require.NoError(t, err)
	require.Len(t, result, 2)

	a := result[0].(*mqlCloudflareZoneCustomTrustStore)
	assert.Equal(t, "cts-1", a.Id.Data)
	assert.Equal(t, "Example Internal Root CA", a.Issuer.Data)
	assert.Equal(t, "SHA256WithRSA", a.Signature.Data)
	assert.Equal(t, "active", a.Status.Data)
	assert.Equal(t, time.Date(2031, 5, 1, 0, 0, 0, 0, time.UTC), a.ExpiresOn.Data.UTC())
	assert.Equal(t, time.Date(2026, 5, 2, 10, 0, 0, 0, time.UTC), a.UpdatedAt.Data.UTC())
	assert.Equal(t, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", a.cachePem)

	b := result[1].(*mqlCloudflareZoneCustomTrustStore)
	assert.Equal(t, "pending_deployment", b.Status.Data)
	assert.True(t, b.ExpiresOn.IsNull(), "absent expires_on reads null, not year 1")
	assert.True(t, b.UploadedOn.IsNull())
	res, err := b.certificate()
	require.NoError(t, err)
	assert.Nil(t, res)
	assert.True(t, b.Certificate.IsNull())
}

func TestCustomTrustStoresWithoutACMIsEmpty(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)

	// Synthetic: a zone without Advanced Certificate Manager answers 403 with
	// the generic code.
	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/acm/custom_trust_store", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		jsonResponse(w, `{"success":false,"errors":[{"code":10000,"message":"Forbidden"}]}`)
	})

	result, err := zone.customTrustStores()
	require.NoError(t, err)
	assert.Empty(t, result)
}
