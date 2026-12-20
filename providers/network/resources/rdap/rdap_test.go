// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package rdap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Fixtures under testdata/ are RDAP answers saved verbatim on 2026-12-18:
//
//	mondoo.json      rdap.verisign.com/com/v1/domain/mondoo.com
//	example.json     rdap.verisign.com/com/v1/domain/example.com
//	mondoo-reg.json  rdap.domrobot.com/domain/MONDOO.COM (registrar record)
//	google-reg.json  rdap.markmonitor.com/rdap/domain/google.com (registrar record)
//	afnic.json       rdap.nic.fr/domain/afnic.fr

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return b
}

func decode(t *testing.T, name string) *Registration {
	t.Helper()
	var d domainResponse
	require.NoError(t, json.Unmarshal(fixture(t, name), &d))
	return d.registration()
}

func ts(s string) *time.Time {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		panic(err)
	}
	return &t
}

func TestDecodeRegistration(t *testing.T) {
	t.Run("thin registry answer", func(t *testing.T) {
		// Measured: rdap.verisign.com, mondoo.com, 2026-12-18
		r := decode(t, "mondoo.json")
		assert.Equal(t, "mondoo.com", r.LDHName)
		assert.Equal(t, "1923953326_DOMAIN_COM-VRSN", r.Handle)
		assert.Equal(t, "INWX GmbH", r.RegistrarName)
		require.NotNil(t, r.RegistrarIANAID)
		assert.Equal(t, int64(1420), *r.RegistrarIANAID)
		assert.Equal(t, ts("2015-04-27T19:13:04Z"), r.RegisteredAt)
		assert.Equal(t, ts("2029-04-27T19:13:04Z"), r.ExpiresAt)
		assert.Equal(t, ts("2026-12-16T13:42:03Z"), r.LastChangedAt)
		assert.Equal(t, []string{"client transfer prohibited"}, r.Status)
		assert.Equal(t, []string{
			"ns-cloud-c1.googledomains.com", "ns-cloud-c2.googledomains.com",
			"ns-cloud-c3.googledomains.com", "ns-cloud-c4.googledomains.com",
		}, r.Nameservers)
		require.NotNil(t, r.DelegationSigned)
		assert.True(t, *r.DelegationSigned)
		assert.True(t, r.TransferLocked())
		// .com is thin: no registrant entity, a link to the registrar's record
		assert.False(t, r.HasRegistrant)
		assert.Empty(t, r.RegistrantOrganization)
		assert.Equal(t, "https://rdap.domrobot.com/domain/MONDOO.COM", r.RelatedURL)
	})

	t.Run("reserved domain without related link", func(t *testing.T) {
		// Measured: rdap.verisign.com, example.com, 2026-12-18
		r := decode(t, "example.json")
		assert.Equal(t, "example.com", r.LDHName)
		assert.Equal(t, "RESERVED-Internet Assigned Numbers Authority", r.RegistrarName)
		require.NotNil(t, r.RegistrarIANAID)
		assert.Equal(t, int64(376), *r.RegistrarIANAID)
		assert.Equal(t, ts("1995-08-14T04:00:00Z"), r.RegisteredAt)
		assert.Equal(t, ts("2027-08-13T04:00:00Z"), r.ExpiresAt)
		assert.Equal(t, []string{"clientDeleteProhibited", "clientTransferProhibited", "clientUpdateProhibited"}, EPPStatus(r.Status))
		assert.Empty(t, r.RelatedURL)
	})

	t.Run("registrar record with an empty registrant", func(t *testing.T) {
		// Measured: rdap.domrobot.com, mondoo.com, 2026-12-18. The registrant
		// entity exists but its fn is empty and it has no org.
		r := decode(t, "mondoo-reg.json")
		assert.True(t, r.HasRegistrant)
		assert.Empty(t, r.RegistrantOrganization)
	})

	t.Run("redacted registrant organization", func(t *testing.T) {
		// Measured: rdap.markmonitor.com, google.com, 2026-12-18. The org is
		// published as "REDACTED FOR PRIVACY".
		r := decode(t, "google-reg.json")
		assert.True(t, r.HasRegistrant)
		assert.Empty(t, r.RegistrantOrganization)
		assert.Equal(t, "Markmonitor Inc.", r.RegistrarName)
	})

	t.Run("country-code registry", func(t *testing.T) {
		// Measured: rdap.nic.fr, afnic.fr, 2026-12-18. The registrant carries
		// only an fn, which can name a person as well as an organization, so it
		// is not reported. The registry acts as registrar and publishes the
		// reserved IANA id 9999. Event dates carry fractional seconds.
		r := decode(t, "afnic.json")
		assert.Equal(t, "afnic.fr", r.LDHName)
		assert.Equal(t, "Registry Operations", r.RegistrarName)
		require.NotNil(t, r.RegistrarIANAID)
		assert.Equal(t, int64(9999), *r.RegistrarIANAID)
		assert.True(t, r.HasRegistrant)
		assert.Empty(t, r.RegistrantOrganization)
		assert.Equal(t, []string{"ok"}, EPPStatus(r.Status))
		assert.False(t, r.TransferLocked())
		assert.Equal(t, ts("2001-12-10T23:00:00Z"), r.RegisteredAt)
		assert.Equal(t, ts("2026-06-05T06:59:15.743011Z"), r.LastChangedAt)
	})

	t.Run("public registrant organization", func(t *testing.T) {
		// Synthetic: a registrant with a structured org value and a person's
		// fn; no target showed a public org. Only the org may come out.
		raw := `{"objectClassName":"domain","ldhName":"Example.ORG.","entities":[{"roles":["registrant"],
			"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Jane Doe"],["org",{},"text",["Example Org","Unit"]],["email",{},"text","jane@example.org"]]]}]}`
		var d domainResponse
		require.NoError(t, json.Unmarshal([]byte(raw), &d))
		r := d.registration()
		assert.Equal(t, "example.org", r.LDHName)
		assert.Equal(t, "Example Org", r.RegistrantOrganization)
	})

	t.Run("absent optional members", func(t *testing.T) {
		// Synthetic: a minimal domain object; no target showed this.
		var d domainResponse
		require.NoError(t, json.Unmarshal([]byte(`{"objectClassName":"domain","ldhName":"x.test","events":[{"eventAction":"expiration","eventDate":"not a date"}]}`), &d))
		r := d.registration()
		assert.Nil(t, r.DelegationSigned)
		assert.Nil(t, r.ExpiresAt)
		assert.Nil(t, r.RegistrarIANAID)
		assert.Empty(t, r.Nameservers)
		assert.False(t, r.TransferLocked())
	})

	t.Run("malformed vcard", func(t *testing.T) {
		// Synthetic: a vcardArray that is not a jCard must not fail the decode.
		var d domainResponse
		require.NoError(t, json.Unmarshal([]byte(`{"entities":[{"roles":["registrar"],"vcardArray":"oops"}]}`), &d))
		assert.Empty(t, d.registration().RegistrarName)
	})
}

func TestEPPStatus(t *testing.T) {
	// Synthetic: RFC 8056 section 2 mappings, including values with no EPP
	// counterpart, odd spacing and case, and a duplicate.
	got := EPPStatus([]string{"Server  Transfer Prohibited", "active", "locked", "server hold", "server transfer prohibited"})
	assert.Equal(t, []string{"serverTransferProhibited", "ok", "serverHold"}, got)
	assert.Equal(t, []string{}, EPPStatus(nil))

	r := &Registration{Status: []string{"server transfer prohibited"}}
	assert.True(t, r.TransferLocked())
	r = &Registration{Status: []string{"client delete prohibited"}}
	assert.False(t, r.TransferLocked())
}

func TestRegistrableDomain(t *testing.T) {
	// Synthetic: public suffix list cases.
	tests := map[string]string{
		"www.example.com":       "example.com",
		"Example.COM.":          "example.com",
		"a.b.example.co.uk":     "example.co.uk",
		"user.github.io":        "github.io", // private suffix: registration is github.io
		"host.corp.internal":    "corp.internal",
		"xn--fiqs8s.xn--55qx5d": "xn--fiqs8s.xn--55qx5d",
	}
	for in, want := range tests {
		got, err := RegistrableDomain(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}
	for _, bad := range []string{"", "com", "co.uk", "192.0.2.1", "2001:db8::1"} {
		_, err := RegistrableDomain(bad)
		assert.Error(t, err, bad)
	}
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	assert.Equal(t, 30*time.Second, parseRetryAfter("30", now))
	assert.Equal(t, 90*time.Second, parseRetryAfter(now.Add(90*time.Second).Format(http.TimeFormat), now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("-5", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("soon", now))
}

func TestBootstrapServerFor(t *testing.T) {
	// Synthetic: longest-match selection and HTTPS preference (RFC 9224).
	b, err := parseBootstrap(bootstrapFile{Services: [][][]string{
		{{"com"}, {"http://plain.example/", "https://com.example/v1"}},
		{{"uk"}, {"https://uk.example/"}},
		{{"co.uk"}, {"https://co-uk.example/"}},
	}})
	require.NoError(t, err)
	assert.Equal(t, "https://com.example/v1/", b.serverFor("example.com"))
	assert.Equal(t, "https://co-uk.example/", b.serverFor("example.co.uk"))
	assert.Equal(t, "https://uk.example/", b.serverFor("example.uk"))
	assert.Equal(t, "", b.serverFor("example.de"))

	_, err = parseBootstrap(bootstrapFile{Services: [][][]string{{{"com"}}}})
	assert.Error(t, err)
	_, err = parseBootstrap(bootstrapFile{})
	assert.Error(t, err)
}

// rdapServer serves a bootstrap file that routes "com" and "test" to itself,
// and the given handlers by path.
func rdapServer(t *testing.T, routes map[string]http.HandlerFunc) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var bootstrapHits atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bootstrap" {
			bootstrapHits.Add(1)
			_, _ = w.Write([]byte(`{"services":[[["com","test"],["` + srv.URL + `/rdap/"]]]}`))
			return
		}
		if h, ok := routes[r.URL.Path]; ok {
			h(w, r)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &bootstrapHits
}

func newTestClient(srv *httptest.Server) *Client {
	return &Client{HTTP: srv.Client(), BootstrapURL: srv.URL + "/bootstrap"}
}

func TestLookup(t *testing.T) {
	body := fixture(t, "mondoo.json")
	srv, hits := rdapServer(t, map[string]http.HandlerFunc{
		"/rdap/domain/mondoo.com": func(w http.ResponseWriter, r *http.Request) {
			assert.Contains(t, r.Header.Get("Accept"), "application/rdap+json")
			w.Header().Set("Content-Type", "application/rdap+json")
			_, _ = w.Write(body)
		},
		"/rdap/domain/busy.com": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", "12")
			w.WriteHeader(http.StatusTooManyRequests)
		},
		"/rdap/domain/down.com": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusBadGateway)
		},
		"/rdap/domain/garbage.com": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("<html>not json</html>"))
		},
	})
	c := newTestClient(srv)
	ctx := context.Background()

	reg, err := c.Lookup(ctx, "MONDOO.com.")
	require.NoError(t, err)
	assert.Equal(t, "mondoo.com", reg.LDHName)
	assert.Equal(t, srv.URL+"/rdap/domain/mondoo.com", reg.Server)

	_, err = c.Lookup(ctx, "unregistered.com")
	assert.ErrorIs(t, err, ErrNotFound)

	_, err = c.Lookup(ctx, "example.de")
	assert.ErrorIs(t, err, ErrNoService)

	_, err = c.Lookup(ctx, "busy.com")
	var httpErr *HTTPError
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, http.StatusTooManyRequests, httpErr.StatusCode)
	assert.Equal(t, 12*time.Second, httpErr.RetryAfter)

	_, err = c.Lookup(ctx, "down.com")
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, http.StatusBadGateway, httpErr.StatusCode)

	_, err = c.Lookup(ctx, "garbage.com")
	var malformed *MalformedError
	assert.ErrorAs(t, err, &malformed)

	// the bootstrap file is fetched once and reused
	assert.Equal(t, int32(1), hits.Load())
}

func TestLookupBootstrapFailure(t *testing.T) {
	// Synthetic: the bootstrap registry itself is down, then answers garbage.
	status := http.StatusServiceUnavailable
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		_, _ = w.Write([]byte(`{"services":[]}`))
	}))
	defer srv.Close()
	c := &Client{HTTP: srv.Client(), BootstrapURL: srv.URL}

	_, err := c.Lookup(context.Background(), "example.com")
	var httpErr *HTTPError
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, http.StatusServiceUnavailable, httpErr.StatusCode)

	status = http.StatusOK
	_, err = c.Lookup(context.Background(), "example.com")
	var malformed *MalformedError
	assert.ErrorAs(t, err, &malformed)
}

func TestLookupOversizedResponse(t *testing.T) {
	// Synthetic: a response past the size cap is rejected, not truncated.
	srv, _ := rdapServer(t, map[string]http.HandlerFunc{
		"/rdap/domain/huge.com": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"ldhName":"` + strings.Repeat("a", maxResponseBytes) + `"}`))
		},
	})
	_, err := newTestClient(srv).Lookup(context.Background(), "huge.com")
	var malformed *MalformedError
	require.ErrorAs(t, err, &malformed)
	assert.False(t, errors.Is(err, ErrNotFound))
}
