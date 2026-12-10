// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	v3 "github.com/exoscale/egoscale/v3"
	"github.com/exoscale/egoscale/v3/credentials"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestDbaasApplyDetail(t *testing.T) {
	r := &mqlExoscaleDbaasService{}
	r.applyDetail(&dbaasDetail{
		version:     new("16"),
		ipFilter:    []string{"0.0.0.0/0"},
		maintenance: &v3.DBAASServiceMaintenance{Dow: "sunday", Time: "02:00:00"},
	})
	assert.Equal(t, "16", r.Version.Data)
	assert.Equal(t, []any{"0.0.0.0/0"}, r.IpFilter.Data)
	assert.Equal(t, "sunday", r.MaintenanceDow.Data)
	assert.Equal(t, "02:00:00", r.MaintenanceTime.Data)
	assert.False(t, r.Version.IsNull())
}

func TestDbaasApplyDetailAbsentValues(t *testing.T) {
	// Thanos has no version; an empty ip filter is an answer (no access), not
	// a missing one.
	r := &mqlExoscaleDbaasService{}
	r.applyDetail(&dbaasDetail{ipFilter: nil})
	assert.True(t, r.Version.IsNull())
	assert.False(t, r.IpFilter.IsNull())
	assert.Equal(t, []any{}, r.IpFilter.Data)
	assert.True(t, r.MaintenanceDow.IsNull())

	// An engine the provider does not know leaves everything null.
	r = &mqlExoscaleDbaasService{}
	r.applyDetail(nil)
	assert.True(t, r.IpFilter.IsNull())
	assert.True(t, r.Version.IsNull())
}

//go:fix inline
func strPtr(s string) *string { return new(s) }

// Synthetic: a self-signed ECDSA P-256 CA generated with openssl for these
// tests (CN "Synthetic DBaaS CA"); no Exoscale organization was read.
const syntheticDbaasCaPem = `-----BEGIN CERTIFICATE-----
MIIBbjCCARSgAwIBAgIUJ6rftNM6djIjlKze6CtNn9VD2eQwCgYIKoZIzj0EAwIw
HTEbMBkGA1UEAwwSU3ludGhldGljIERCYWFTIENBMB4XDTI2MTIxMDA0NDQxMFoX
DTM2MTIwNzA0NDQxMFowHTEbMBkGA1UEAwwSU3ludGhldGljIERCYWFTIENBMFkw
EwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdm1O/VBZg7t88vcYSY7dk4BahZ5/n/yI
KGlvNTxJ2c+dbHdljZ9vDcLQTQju9kw+RYeHYR2jhFXP+ccT1qdFe6MyMDAwHQYD
VR0OBBYEFCClVVL+Qp7hUY8Xhg7Y978Ym4mIMA8GA1UdEwEB/wQFMAMBAf8wCgYI
KoZIzj0EAwIDSAAwRQIgDSeqKN+RPKKGOGuaxIOxEG5syg9vZ7qVFSYYiKFXYMYC
IQDMsn4ZEjUDv1w+/KwZulv0Nwj/h8UQr1We0A2DOMOilg==
-----END CERTIFICATE-----
`

// Synthetic: the public key of the CA above, as a non-certificate block.
const syntheticPublicKeyPem = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdm1O/VBZg7t88vcYSY7dk4BahZ5/
n/yIKGlvNTxJ2c+dbHdljZ9vDcLQTQju9kw+RYeHYR2jhFXP+ccT1qdFew==
-----END PUBLIC KEY-----
`

func TestCertificatePEMBlocks(t *testing.T) {
	t.Run("certificate passes through", func(t *testing.T) {
		// Synthetic: the shape the API documents, one PEM certificate.
		assert.Equal(t, syntheticDbaasCaPem, certificatePEMBlocks(syntheticDbaasCaPem))
	})
	t.Run("other blocks are dropped", func(t *testing.T) {
		// Synthetic: a bundle with a non-certificate block on either side.
		in := syntheticPublicKeyPem + syntheticDbaasCaPem + syntheticPublicKeyPem
		assert.Equal(t, syntheticDbaasCaPem, certificatePEMBlocks(in))
	})
	t.Run("empty is empty", func(t *testing.T) {
		// Synthetic: no certificate in the answer must read as null.
		assert.Equal(t, "", certificatePEMBlocks(""))
		assert.Equal(t, "", certificatePEMBlocks(" \n\t"))
	})
	t.Run("text without a PEM block is kept", func(t *testing.T) {
		// Synthetic: a damaged value goes on to the parser, which reports it,
		// rather than reading as no certificate.
		assert.Equal(t, "not a certificate", certificatePEMBlocks(" not a certificate\n"))
	})
}

// dbaasCaClient returns an SDK client whose endpoint answers every request
// with status and body, and records the path it was asked for.
func dbaasCaClient(t *testing.T, status int, body string, path *string) *v3.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*path = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, err := v3.NewClient(credentials.NewStaticCredentials("EXOtest", "secret"),
		v3.ClientOptWithEndpoint(v3.Endpoint(srv.URL)),
		v3.ClientOptWithHTTPClient(srv.Client()))
	require.NoError(t, err)
	return c
}

func TestFetchDbaasCaPem(t *testing.T) {
	t.Run("certificate", func(t *testing.T) {
		// Synthetic: GetDBAASCACertificateResponse as egoscale v3 decodes it.
		var path string
		body := `{"certificate":"` + strings.ReplaceAll(syntheticDbaasCaPem, "\n", `\n`) + `"}`
		got, err := fetchDbaasCaPem(dbaasCaClient(t, 200, body, &path))
		require.NoError(t, err)
		assert.Equal(t, syntheticDbaasCaPem, got)
		assert.Equal(t, "/dbaas-ca-certificate", path)
	})
	t.Run("absent certificate", func(t *testing.T) {
		// Synthetic: an answer without the certificate field.
		var path string
		got, err := fetchDbaasCaPem(dbaasCaClient(t, 200, `{}`, &path))
		require.NoError(t, err)
		assert.Equal(t, "", got)
	})
	t.Run("refusal is an error", func(t *testing.T) {
		// Synthetic: an API key whose IAM policy denies the operation.
		var path string
		_, err := fetchDbaasCaPem(dbaasCaClient(t, 403, `{"message":"Forbidden by IAM policy"}`, &path))
		require.Error(t, err)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	})
}
