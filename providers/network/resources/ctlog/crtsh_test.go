// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ctlog

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testdata/crtsh-example.com.json is crt.sh's answer to
// https://crt.sh/?q=example.com&output=json, saved on 2026-12-18. Two of the
// 85 entries it returned were removed because their issuer and subject name
// third-party companies; the other 83 are verbatim.

func loadCrtShFixture(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/crtsh-example.com.json")
	require.NoError(t, err)
	return b
}

func ts(s string) *time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return &t
}

func TestDecodeCrtSh(t *testing.T) {
	// Measured: crt.sh, example.com, 2026-12-18
	var raw []crtShEntry
	require.NoError(t, json.Unmarshal(loadCrtShFixture(t), &raw))
	entries := decodeCrtSh(raw)
	require.Len(t, entries, 83)

	byID := map[int64]Entry{}
	for _, e := range entries {
		byID[e.ID] = e
	}

	e := byID[29581277802]
	require.NotNil(t, e.IssuerCAID)
	assert.Equal(t, int64(413868), *e.IssuerCAID)
	assert.Equal(t, "C=US, O=SSL Corporation, CN=Cloudflare TLS Issuing ECC CA 3", e.IssuerName)
	assert.Equal(t, "example.com", e.CommonName)
	assert.Equal(t, []string{"*.example.com", "example.com"}, e.NameValue)
	assert.Equal(t, "01eee6aabb521d5e14fc315fd9985690", e.SerialNumber)
	assert.Equal(t, ts("2026-09-26T22:49:11Z"), e.NotBefore)
	assert.Equal(t, ts("2026-12-25T22:56:35Z"), e.NotAfter)
	// crt.sh no longer returns entry_timestamp
	assert.Nil(t, e.EntryTimestamp)

	// a name with spaces stays one name
	e = byID[10570508844]
	assert.Equal(t, []string{"as207960 test intermediate - example.com"}, e.NameValue)
	assert.Equal(t, "1000", e.SerialNumber)
}

func TestDecodeCrtShSynthetic(t *testing.T) {
	// Synthetic: duplicate IDs, mixed-case and repeated names, fractional
	// seconds, an entry_timestamp, absent optional members; no target
	// showed these together.
	raw := []crtShEntry{
		{ID: 2, NameValue: "WWW.Example.com\nwww.example.com\n\nexample.com", NotBefore: "2026-01-01T00:00:00.123", EntryTimestamp: "2026-01-01T00:01:02.5", SerialNumber: "ABCD"},
		{ID: 2, NameValue: "dup.example.com"},
		{ID: 3, NotBefore: "garbage"},
	}
	entries := decodeCrtSh(raw)
	require.Len(t, entries, 2)
	assert.Equal(t, []string{"www.example.com", "example.com"}, entries[0].NameValue)
	assert.Equal(t, "abcd", entries[0].SerialNumber)
	assert.Equal(t, time.Date(2026, 1, 1, 0, 0, 0, 123000000, time.UTC), *entries[0].NotBefore)
	assert.Equal(t, time.Date(2026, 1, 1, 0, 1, 2, 500000000, time.UTC), *entries[0].EntryTimestamp)
	assert.Nil(t, entries[0].IssuerCAID)
	assert.Nil(t, entries[1].NotBefore)
	assert.Equal(t, []string{}, entries[1].NameValue)
}

func TestParseRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
	assert.Equal(t, 7*time.Second, parseRetryAfter("7", now))
	assert.Equal(t, time.Minute, parseRetryAfter(now.Add(time.Minute).Format(http.TimeFormat), now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("", now))
	assert.Equal(t, time.Duration(0), parseRetryAfter("-1", now))
}

func testCrtSh(srv *httptest.Server) *CrtSh {
	return &CrtSh{HTTP: srv.Client(), BaseURL: srv.URL + "/", Retries: 2, Backoff: time.Millisecond, MaxBackoff: 10 * time.Millisecond}
}

func TestCrtShSearch(t *testing.T) {
	fixture := loadCrtShFixture(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		assert.Equal(t, "json", q.Get("output"))
		assert.Equal(t, "expired", q.Get("exclude"))
		assert.Equal(t, "Y", q.Get("deduplicate"))
		switch q.Get("q") {
		case "example.com":
			_, _ = w.Write(fixture)
		case "empty.example":
			// Measured: crt.sh answers a search with no results as 200 and []
			_, _ = w.Write([]byte("[]"))
		case "html.example":
			_, _ = w.Write([]byte("<html>maintenance</html>"))
		default:
			t.Errorf("unexpected query %q", q.Get("q"))
		}
	}))
	defer srv.Close()
	c := testCrtSh(srv)

	entries, err := c.Search(context.Background(), "Example.com.")
	require.NoError(t, err)
	assert.Len(t, entries, 83)
	// newest first: the latest notBefore in the fixture
	assert.Equal(t, int64(30003111654), entries[0].ID)

	entries, err = c.Search(context.Background(), "empty.example")
	require.NoError(t, err)
	assert.NotNil(t, entries)
	assert.Empty(t, entries)

	_, err = c.Search(context.Background(), "html.example")
	var malformed *MalformedError
	assert.ErrorAs(t, err, &malformed)

	_, err = c.Search(context.Background(), "192.0.2.1")
	assert.Error(t, err)
}

func TestCrtShRetriesThenFails(t *testing.T) {
	// Measured: during a crt.sh outage on 2026-12-18 the same search answered
	// 502 and 404 in turn, minutes after it had returned 85 certificates.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1)%2 == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	_, err := testCrtSh(srv).Search(context.Background(), "example.com")
	var httpErr *HTTPError
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, int32(3), hits.Load(), "one try plus two retries")
}

func TestCrtShRetryRecovers(t *testing.T) {
	// Synthetic: a 503 with Retry-After, then success.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`[{"id":1,"name_value":"a.example.com"}]`))
	}))
	defer srv.Close()

	entries, err := testCrtSh(srv).Search(context.Background(), "example.com")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, int32(2), hits.Load())
}

func TestCrtShNoRetryOnClientError(t *testing.T) {
	// Synthetic: a 400 is not an overload and is not retried.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()
	_, err := testCrtSh(srv).Search(context.Background(), "example.com")
	var httpErr *HTTPError
	require.ErrorAs(t, err, &httpErr)
	assert.Equal(t, http.StatusBadRequest, httpErr.StatusCode)
	assert.Equal(t, int32(1), hits.Load())
}

func TestCrtShSpacing(t *testing.T) {
	// Synthetic: two requests are at least MinInterval apart. The times are
	// taken where the client sends each request, not where the server
	// receives it: the first request also dials the connection, so its
	// arrival lags its start more than the second's does.
	var times []time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[]"))
	}))
	defer srv.Close()
	c := testCrtSh(srv)
	next := c.HTTP.Transport
	c.HTTP = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		times = append(times, time.Now())
		return next.RoundTrip(r)
	})}
	c.MinInterval = 150 * time.Millisecond
	for i := 0; i < 2; i++ {
		_, err := c.Search(context.Background(), "example.com")
		require.NoError(t, err)
	}
	require.Len(t, times, 2)
	assert.GreaterOrEqual(t, times[1].Sub(times[0]), 150*time.Millisecond)
}

func TestCrtShCertificatePEM(t *testing.T) {
	// Synthetic: the download endpoint answering a certificate, and answering
	// HTML instead.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("d") {
		case "1":
			_, _ = w.Write([]byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"))
		default:
			_, _ = w.Write([]byte("<html>Certificate not found</html>"))
		}
	}))
	defer srv.Close()
	c := testCrtSh(srv)

	pem, err := c.CertificatePEM(context.Background(), 1)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(pem), "-----BEGIN CERTIFICATE-----"))

	_, err = c.CertificatePEM(context.Background(), 2)
	var malformed *MalformedError
	assert.ErrorAs(t, err, &malformed)
}

func TestCrtShOversizedResponse(t *testing.T) {
	// Synthetic: a response past the size cap is rejected, not truncated.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[" + strings.Repeat(" ", crtShMaxResponseBytes) + "]"))
	}))
	defer srv.Close()
	_, err := testCrtSh(srv).Search(context.Background(), "example.com")
	var malformed *MalformedError
	assert.ErrorAs(t, err, &malformed)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
