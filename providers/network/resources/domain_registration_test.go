// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/resources/rdap"
	"go.mondoo.com/mql/utils/syncx"
)

func TestClassifyRDAPError(t *testing.T) {
	// Synthetic: one case per error kind the lookup can produce.
	tests := []struct {
		name string
		err  error
		kind error
	}{
		{"no rdap service for the tld", rdap.ErrNoService, llx.ErrNotApplicable},
		{"rate limited", &rdap.HTTPError{StatusCode: 429, RetryAfter: time.Minute}, llx.ErrTooManyRequests},
		{"rate limited without hint", &rdap.HTTPError{StatusCode: 429}, llx.ErrTooManyRequests},
		{"unauthenticated", &rdap.HTTPError{StatusCode: 401}, llx.ErrUnauthenticated},
		{"forbidden", &rdap.HTTPError{StatusCode: 403}, llx.ErrForbidden},
		{"server error", &rdap.HTTPError{StatusCode: 503}, llx.ErrTargetUnavailable},
		{"malformed", &rdap.MalformedError{URL: "u", Err: errors.New("bad")}, llx.ErrMalformedData},
		{"timeout", context.DeadlineExceeded, llx.ErrTargetUnavailable},
		{"connection refused", &net.OpError{Op: "dial", Err: errors.New("connection refused")}, llx.ErrTargetUnavailable},
		{"dns failure", &net.DNSError{Err: "no such host", Name: "rdap.example"}, llx.ErrTargetUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := classifyRDAPError("example.com", tt.err)
			assert.ErrorIs(t, got, tt.kind)
		})
	}

	t.Run("other http status stays unclassified", func(t *testing.T) {
		got := classifyRDAPError("example.com", &rdap.HTTPError{StatusCode: 400})
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(got))
	})
	t.Run("retry-after is carried", func(t *testing.T) {
		got := classifyRDAPError("example.com", &rdap.HTTPError{StatusCode: 429, RetryAfter: time.Minute})
		var e *llx.Error
		require.ErrorAs(t, got, &e)
		assert.Equal(t, time.Minute, e.RetryAfter)
	})
}

// withRDAPServer points registration lookups at an httptest server whose
// bootstrap routes .com to it, and serves fixtures by path.
func withRDAPServer(t *testing.T, routes map[string]string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/bootstrap":
			_, _ = w.Write([]byte(`{"services":[[["com"],["` + srv.URL + `/rdap/"]]]}`))
		case strings.HasSuffix(r.URL.Path, "/down"):
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			f, ok := routes[r.URL.Path]
			if !ok {
				http.NotFound(w, r)
				return
			}
			body, err := os.ReadFile("rdap/testdata/" + f)
			require.NoError(t, err)
			body = []byte(strings.ReplaceAll(string(body), "https://rdap.domrobot.com/domain/MONDOO.COM", srv.URL+"/registrar/MONDOO.COM"))
			_, _ = w.Write(body)
		}
	}))
	t.Cleanup(srv.Close)

	client := &rdap.Client{HTTP: srv.Client(), BootstrapURL: srv.URL + "/bootstrap"}
	prev := rdapClient
	rdapClient = func() *rdap.Client { return client }
	t.Cleanup(func() { rdapClient = prev })
	return srv
}

func testDomainName(fqdn string) *mqlDomainName {
	return &mqlDomainName{
		MqlRuntime: &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}},
		Fqdn:       plugin.TValue[string]{Data: fqdn, State: plugin.StateIsSet},
	}
}

func TestDomainNameRegistration(t *testing.T) {
	withRDAPServer(t, map[string]string{
		// Measured: rdap.verisign.com and rdap.domrobot.com, mondoo.com, 2026-12-18
		"/rdap/domain/mondoo.com":   "mondoo.json",
		"/registrar/MONDOO.COM":     "mondoo-reg.json",
		"/rdap/domain/redacted.com": "google-reg.json",
	})

	t.Run("subdomain resolves to the registrable domain", func(t *testing.T) {
		rec, err := testDomainName("www.mondoo.com").registration()
		require.NoError(t, err)
		require.NotNil(t, rec)
		assert.Equal(t, "mondoo.com", rec.LdhName.Data)
		assert.Equal(t, "INWX GmbH", rec.RegistrarName.Data)
		assert.Equal(t, int64(1420), rec.RegistrarIanaId.Data)
		assert.Equal(t, time.Date(2029, 4, 27, 19, 13, 4, 0, time.UTC), *rec.ExpiresAt.Data)
		assert.Equal(t, []any{"client transfer prohibited"}, rec.Status.Data)
		assert.Equal(t, []any{"clientTransferProhibited"}, rec.EppStatus.Data)
		assert.True(t, rec.TransferLocked.Data)
		assert.True(t, rec.DelegationSigned.Data)
		require.Len(t, rec.Nameservers.Data, 4)
		assert.Equal(t, "ns-cloud-c1.googledomains.com", rec.Nameservers.Data[0].(*mqlDns).Fqdn.Data)

		// .com is thin, so the registrar's record is read; it has an empty
		// registrant, which is null rather than an empty string
		org, err := rec.registrantOrganization()
		require.NoError(t, err)
		assert.Empty(t, org)
		assert.True(t, rec.RegistrantOrganization.IsNull())
	})

	t.Run("registry without registrant and registrar down", func(t *testing.T) {
		// Synthetic: the registrar's RDAP server is unavailable, which must be
		// an error, not a null organization.
		rec, err := testDomainName("mondoo.com").registration()
		require.NoError(t, err)
		rec.relatedURL = strings.TrimSuffix(rec.relatedURL, "/MONDOO.COM") + "/down"
		rec.RegistrantOrganization = plugin.TValue[string]{}
		_, err = rec.registrantOrganization()
		assert.ErrorIs(t, err, llx.ErrTargetUnavailable)
	})

	t.Run("redacted registrant in the registry answer", func(t *testing.T) {
		// Measured: rdap.markmonitor.com, google.com, 2026-12-18, served as the
		// registry answer for redacted.com. The registrant entity is present,
		// so no second lookup happens.
		rec, err := testDomainName("redacted.com").registration()
		require.NoError(t, err)
		assert.Empty(t, rec.relatedURL)
		_, err = rec.registrantOrganization()
		require.NoError(t, err)
		assert.True(t, rec.RegistrantOrganization.IsNull())
	})

	t.Run("unregistered domain is null", func(t *testing.T) {
		d := testDomainName("never-registered.com")
		rec, err := d.registration()
		require.NoError(t, err)
		assert.Nil(t, rec)
		assert.True(t, d.Registration.IsNull())
	})

	t.Run("ip address is null", func(t *testing.T) {
		d := testDomainName("192.0.2.10")
		rec, err := d.registration()
		require.NoError(t, err)
		assert.Nil(t, rec)
		assert.True(t, d.Registration.IsNull())
	})

	t.Run("tld without rdap is not applicable", func(t *testing.T) {
		_, err := testDomainName("example.de").registration()
		assert.ErrorIs(t, err, llx.ErrNotApplicable)
	})

	t.Run("public suffix is not applicable", func(t *testing.T) {
		_, err := testDomainName("co.uk").registration()
		assert.ErrorIs(t, err, llx.ErrNotApplicable)
	})
}
