// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/ejbca/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func TestParseRevision(t *testing.T) {
	// Measured: /v1/ca/status of the keyfactor/ejbca-ce container, 2026-12-24.
	version, edition := parseRevision("EJBCA 9.6.3 Community (74b7e5206ba0945801c7d1ac718ed6e2c39a92df)")
	assert.Equal(t, "9.6.3", version)
	assert.Equal(t, "Community", edition)

	// Synthetic: other shapes of the line; no instance showed these.
	version, edition = parseRevision("EJBCA 9.3.2 Enterprise (working copy)")
	assert.Equal(t, "9.3.2", version)
	assert.Equal(t, "Enterprise", edition)
	version, edition = parseRevision("EJBCA 8.0.0")
	assert.Equal(t, "8.0.0", version)
	assert.Equal(t, "", edition)
	version, edition = parseRevision("something else")
	assert.Equal(t, "", version)
	assert.Equal(t, "", edition)
}

func TestMillis(t *testing.T) {
	// Measured: revocationDate of the revoked certificate in the fixture.
	got, ok := millis(1798126432611)
	require.True(t, ok)
	assert.Equal(t, time.Date(2026, 12, 24, 15, 33, 52, 611000000, time.UTC), got)
	// Measured: EJBCA writes -1 for a certificate that is not revoked.
	_, ok = millis(-1)
	assert.False(t, ok)
}

// fixtureRuntime is a runtime whose connection talks to a local TLS server
// that answers with the recorded responses of an EJBCA instance.
//
// Measured: keyfactor/ejbca-ce 9.6.3 container, 2026-12-24, with two root
// CAs (one with EC P-384 keys), an active certificate with alternative
// names, a certificate revoked for key compromise, and an active one issued
// by the other CA. The search fixture leaves out the instance's own
// administrator and server certificates.
func fixtureRuntime(t *testing.T, requests *[]string) *plugin.Runtime {
	t.Helper()
	fixture := func(name string) []byte {
		data, err := os.ReadFile("testdata/" + name)
		require.NoError(t, err)
		return data
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests != nil {
			*requests = append(*requests, r.Method+" "+r.URL.Path)
		}
		const root = "/ejbca/ejbca-rest-api"
		switch {
		case r.URL.Path == root+"/v1/ca/status":
			_, _ = w.Write([]byte(`{"status":"OK","version":"1.0","revision":"EJBCA 9.6.3 Community (74b7e5206ba0945801c7d1ac718ed6e2c39a92df)"}`))
		case r.URL.Path == root+"/v1/ca":
			_, _ = w.Write(fixture("ca-list.json"))
		case r.URL.Path == root+"/v2/certificate/search":
			_, _ = w.Write(fixture("certificate-search.json"))
		case r.URL.Path == root+"/v1/ca/CN=Example Issuing CA,O=Example Org,C=DE/getLatestCrl":
			_, _ = w.Write(fixture("crl.json"))
		case strings.HasSuffix(r.URL.Path, "/getLatestCrl"):
			// Synthetic: a CA without a CRL.
			_, _ = w.Write([]byte(`{"crl":null,"response_format":"DER"}`))
		case r.URL.Path == root+"/v2/certificate/profile/SERVER":
			_, _ = w.Write(fixture("profile-server.json"))
		default:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error_code":400,"error_message":"Invalid search criteria, unknown certificate profile."}`))
		}
	}))
	t.Cleanup(srv.Close)

	certPEM, keyPEM := throwawayClientCertificate(t)
	conn, err := connection.NewEjbcaConnection(1, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{
			connection.OptionURL:               srv.URL,
			connection.OptionClientCertificate: string(certPEM),
			connection.OptionCACertificate:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})),
		},
		Credentials: []*vault.Credential{vault.NewPrivateKeyCredential("", keyPEM, "")},
	})
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// throwawayClientCertificate makes a self-signed certificate and key, which
// the connection needs to exist. The test server asks for none.
func throwawayClientCertificate(t *testing.T) (certPEM []byte, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test client"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func fixtureRoot(t *testing.T, requests *[]string) *mqlEjbca {
	t.Helper()
	root, err := CreateResource(fixtureRuntime(t, requests), "ejbca", nil)
	require.NoError(t, err)
	return root.(*mqlEjbca)
}

func TestInstance(t *testing.T) {
	root := fixtureRoot(t, nil)
	assert.Equal(t, "9.6.3", root.GetVersion().Data)
	assert.Equal(t, "Community", root.GetEdition().Data)
}

func TestCertificateAuthorities(t *testing.T) {
	root := fixtureRoot(t, nil)
	cas := root.GetCertificateAuthorities()
	require.NoError(t, cas.Error)
	require.Len(t, cas.Data, 2)

	mgmt := cas.Data[0].(*mqlEjbcaCertificateAuthority)
	assert.Equal(t, int64(-1316289441), mgmt.GetId().Data)
	assert.Equal(t, "ManagementCA", mgmt.GetName().Data)
	assert.Equal(t, mgmt.GetSubjectDn().Data, mgmt.GetIssuerDn().Data)
	assert.False(t, mgmt.GetExternal().Data)
	assert.Equal(t, time.Date(2036, 12, 23, 15, 31, 43, 0, time.UTC), mgmt.GetExpiresAt().Data.UTC())

	issuing := cas.Data[1].(*mqlEjbcaCertificateAuthority)
	assert.Equal(t, "CN=Example Issuing CA,O=Example Org,C=DE", issuing.GetSubjectDn().Data)

	// The CA's own certificate is found by subject, and is not among the
	// certificates it issued.
	own := issuing.GetCertificate()
	require.NoError(t, own.Error)
	require.NotNil(t, own.Data)
	assert.Equal(t, "3e203d199009b169d29adfc87ebada9a757c9470", own.Data.GetFingerprint().Data)
	assert.Equal(t, "rootCa", own.Data.GetType().Data)

	issued := issuing.GetCertificates()
	require.NoError(t, issued.Error)
	subjects := []string{}
	for _, c := range issued.Data {
		subjects = append(subjects, c.(*mqlEjbcaCertificate).GetSubjectDn().Data)
	}
	assert.Equal(t, []string{"CN=web01.example.com,O=Example Org,C=DE", "CN=db01.example.com,O=Example Org,C=DE"}, subjects)

	issued = mgmt.GetCertificates()
	require.NoError(t, issued.Error)
	require.Len(t, issued.Data, 1)
	assert.Equal(t, "CN=old01.example.com,O=Example Org,C=DE", issued.Data[0].(*mqlEjbcaCertificate).GetSubjectDn().Data)
}

func TestCertificateRevocationList(t *testing.T) {
	var requests []string
	root := fixtureRoot(t, &requests)
	cas := root.GetCertificateAuthorities()
	require.NoError(t, cas.Error)
	issuing := cas.Data[1].(*mqlEjbcaCertificateAuthority)

	// Measured: `openssl crl -text` on the same CRL prints CRL Number 1,
	// Last Update Dec 24 15:32:52 2026 GMT, Next Update Dec 25 15:32:51 2026
	// GMT. It was issued before the one revocation, so it lists none.
	assert.Equal(t, int64(1), issuing.GetCrlNumber().Data)
	assert.Equal(t, time.Date(2026, 12, 24, 15, 32, 52, 0, time.UTC), *issuing.GetCrlIssuedAt().Data)
	assert.Equal(t, time.Date(2026, 12, 25, 15, 32, 51, 0, time.UTC), *issuing.GetCrlNextUpdateAt().Data)
	entries := issuing.GetCrlEntryCount()
	require.NoError(t, entries.Error)
	assert.Equal(t, int64(0), entries.Data)
	assert.False(t, entries.IsNull())

	// The four fields cost one request.
	crlRequests := 0
	for _, r := range requests {
		if strings.HasSuffix(r, "/getLatestCrl") {
			crlRequests++
		}
	}
	assert.Equal(t, 1, crlRequests)

	// Synthetic: a CA without a CRL has null fields, not zeros.
	mgmt := cas.Data[0].(*mqlEjbcaCertificateAuthority)
	number := mgmt.GetCrlNumber()
	require.NoError(t, number.Error)
	assert.True(t, number.IsNull())
	next := mgmt.GetCrlNextUpdateAt()
	require.NoError(t, next.Error)
	assert.Nil(t, next.Data)
	count := mgmt.GetCrlEntryCount()
	require.NoError(t, count.Error)
	assert.True(t, count.IsNull())
}
