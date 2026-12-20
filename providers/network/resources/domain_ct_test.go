// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/resources/ctlog"
	"go.mondoo.com/mql/utils/syncx"
)

// fakeCTSource stands in for a CT log search service, which is what the
// ctlog.Source interface exists for.
type fakeCTSource struct {
	entries  map[string][]ctlog.Entry
	err      error
	pem      []byte
	searched []string
}

func (f *fakeCTSource) Name() string { return "fake" }

func (f *fakeCTSource) Search(ctx context.Context, domain string) ([]ctlog.Entry, error) {
	f.searched = append(f.searched, domain)
	if f.err != nil {
		return nil, f.err
	}
	return f.entries[domain], nil
}

func (f *fakeCTSource) CertificatePEM(ctx context.Context, id int64) ([]byte, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.pem, nil
}

func withCTSource(t *testing.T, src ctlog.Source) {
	t.Helper()
	prev := ctSource
	ctSource = func() ctlog.Source { return src }
	t.Cleanup(func() { ctSource = prev })
}

func ctTestDomainName(fqdn string) *mqlDomainName {
	return &mqlDomainName{
		MqlRuntime: &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}},
		Fqdn:       plugin.TValue[string]{Data: fqdn, State: plugin.StateIsSet},
	}
}

func TestDomainNameCtCertificates(t *testing.T) {
	caID := int64(413868)
	notBefore := time.Date(2026, 9, 26, 22, 49, 11, 0, time.UTC)
	notAfter := time.Date(2026, 12, 25, 22, 56, 35, 0, time.UTC)
	// Measured: crt.sh, example.com, 2026-12-18 (one entry of the fixture in
	// ctlog/testdata, as the crt.sh client decodes it)
	src := &fakeCTSource{entries: map[string][]ctlog.Entry{
		"www.example.com": {{
			ID: 29581277802, IssuerCAID: &caID,
			IssuerName:   "C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3",
			CommonName:   "example.com",
			NameValue:    []string{"*.example.com", "example.com"},
			SerialNumber: "01eee6aabb521d5e14fc315fd9985690",
			NotBefore:    &notBefore, NotAfter: &notAfter,
		}},
	}}
	withCTSource(t, src)

	t.Run("entries become resources", func(t *testing.T) {
		list, err := ctTestDomainName("WWW.Example.com.").ctCertificates()
		require.NoError(t, err)
		assert.Equal(t, []string{"www.example.com"}, src.searched)
		require.Len(t, list, 1)
		c := list[0].(*mqlDomainNameCtCertificate)
		assert.Equal(t, int64(29581277802), c.Id.Data)
		assert.Equal(t, int64(413868), c.IssuerCaId.Data)
		assert.Equal(t, "C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3", c.IssuerName.Data)
		assert.Equal(t, []any{"*.example.com", "example.com"}, c.NameValue.Data)
		assert.Equal(t, notAfter, *c.NotAfter.Data)
		assert.True(t, c.EntryTimestamp.IsNull())
		assert.Equal(t, "domainName.ctCertificate/fake/29581277802", c.__id)
	})

	t.Run("no certificates is an empty list", func(t *testing.T) {
		// Synthetic: a name nothing was ever issued for.
		list, err := ctTestDomainName("nothing.example").ctCertificates()
		require.NoError(t, err)
		assert.NotNil(t, list)
		assert.Empty(t, list)
	})

	t.Run("ip address is null", func(t *testing.T) {
		d := ctTestDomainName("192.0.2.1")
		list, err := d.ctCertificates()
		require.NoError(t, err)
		assert.Nil(t, list)
		assert.True(t, d.CtCertificates.IsNull())
	})
}

func TestDomainNameCtCertificatesOutage(t *testing.T) {
	// Synthetic: the search service is down; the list must be an error, not
	// empty, so `ctCertificates.all(...)` cannot pass vacuously.
	withCTSource(t, &fakeCTSource{err: &ctlog.HTTPError{StatusCode: 502}})
	list, err := ctTestDomainName("example.com").ctCertificates()
	assert.Nil(t, list)
	assert.ErrorIs(t, err, llx.ErrTargetUnavailable)
}

func TestDomainNameCtCertificateDownload(t *testing.T) {
	// Synthetic: the service serves a real certificate file from the
	// certificates package's testdata.
	pem, err := os.ReadFile("certificates/testdata/google.crt")
	require.NoError(t, err)
	src := &fakeCTSource{pem: pem}
	rec := &mqlDomainNameCtCertificate{
		MqlRuntime: &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}},
		Id:         plugin.TValue[int64]{Data: 1, State: plugin.StateIsSet},
	}
	rec.source = src

	cert, err := rec.certificate()
	require.NoError(t, err)
	require.NotNil(t, cert)
	serial := cert.GetSerial()
	require.NoError(t, serial.Error)
	assert.Equal(t, "b2:6c:68:c0:28:6d:9e:92:08:00:00:00:00:43:55:25", serial.Data)

	src.pem = []byte("<html>not a certificate</html>")
	_, err = rec.certificate()
	assert.ErrorIs(t, err, llx.ErrMalformedData)

	src.err = &ctlog.HTTPError{StatusCode: 404}
	_, err = rec.certificate()
	assert.ErrorIs(t, err, llx.ErrTargetUnavailable)
}

func TestClassifyCTError(t *testing.T) {
	// Synthetic: one case per error kind.
	tests := []struct {
		name string
		err  error
		kind error
	}{
		{"rate limited", &ctlog.HTTPError{StatusCode: 429, RetryAfter: time.Second}, llx.ErrTooManyRequests},
		{"forbidden", &ctlog.HTTPError{StatusCode: 403}, llx.ErrForbidden},
		{"backend 404", &ctlog.HTTPError{StatusCode: 404}, llx.ErrTargetUnavailable},
		{"bad gateway", &ctlog.HTTPError{StatusCode: 502}, llx.ErrTargetUnavailable},
		{"malformed", &ctlog.MalformedError{URL: "u", Err: errors.New("x")}, llx.ErrMalformedData},
		{"timeout", context.DeadlineExceeded, llx.ErrTargetUnavailable},
		{"connection refused", &net.OpError{Op: "dial", Err: errors.New("refused")}, llx.ErrTargetUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.ErrorIs(t, classifyCTError("crt.sh", "example.com", tt.err), tt.kind)
		})
	}
	got := classifyCTError("crt.sh", "example.com", &ctlog.HTTPError{StatusCode: 400})
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(got))

	var e *llx.Error
	require.ErrorAs(t, classifyCTError("crt.sh", "example.com", &ctlog.HTTPError{StatusCode: 429, RetryAfter: time.Second}), &e)
	assert.Equal(t, time.Second, e.RetryAfter)
}
