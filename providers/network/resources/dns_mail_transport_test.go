// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/network/resources/dnsshake"
)

func TestTxtLookupFailure(t *testing.T) {
	// Synthetic: one case per outcome a lookup can have.
	lookup := func(rec dnsshake.DnsRecord) error {
		return txtLookupFailure("_dmarc.example.com", map[string]dnsshake.DnsRecord{"TXT": rec})
	}

	err := lookup(dnsshake.DnsRecord{ErrorMessage: "read udp: i/o timeout"})
	assert.ErrorIs(t, err, llx.ErrTargetUnavailable)
	assert.ErrorContains(t, err, "_dmarc.example.com: read udp: i/o timeout")

	// a refusal says nothing about the records, so it must not read as "none"
	for _, rcode := range []string{"SERVFAIL", "REFUSED", "NOTIMP", "FORMERR"} {
		err = lookup(dnsshake.DnsRecord{RCode: rcode})
		assert.ErrorIs(t, err, llx.ErrTargetUnavailable, rcode)
		assert.ErrorContains(t, err, "the resolver answered "+rcode)
	}

	assert.NoError(t, lookup(dnsshake.DnsRecord{RCode: "NXDOMAIN"}), "a missing name was answered")
	assert.NoError(t, lookup(dnsshake.DnsRecord{RCode: "NOERROR"}))
	assert.NoError(t, txtLookupFailure("_dmarc.example.com", nil))
}

func TestSingleVersionedRecord(t *testing.T) {
	// Synthetic: the selection rules of RFC 8461 section 3.1. The valid record
	// is the RFC's own example.
	valid := "v=STSv1; id=20160831085700Z;"
	tests := []struct {
		name string
		txts []string
		ok   bool
	}{
		{"one record", []string{valid}, true},
		{"space before the delimiter", []string{"v=STSv1 ; id=1"}, true},
		{"unrelated records are dropped", []string{"google-site-verification=x", valid}, true},
		{"two records count as none", []string{valid, "v=STSv1; id=2"}, false},
		{"version is case-sensitive", []string{"v=stsv1; id=1"}, false},
		{"version must come first", []string{"id=1; v=STSv1;"}, false},
		{"longer version is another version", []string{"v=STSv10; id=1"}, false},
		{"none", nil, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, ok := singleVersionedRecord(tc.txts, mtaStsVersion)
			assert.Equal(t, tc.ok, ok)
		})
	}

	got, ok := singleVersionedRecord([]string{"other", valid}, mtaStsVersion)
	require.True(t, ok)
	assert.Equal(t, valid, got)
}

func TestHasNoAddress(t *testing.T) {
	type recs = map[string]dnsshake.DnsRecord
	// Measured: mta-sts.cloudflare.com answers both lookups with NOERROR and
	// no records, though _mta-sts.cloudflare.com announces a policy,
	// 2026-12-22.
	assert.True(t, hasNoAddress(recs{}))

	// Synthetic: the other outcomes of the two lookups.
	assert.True(t, hasNoAddress(recs{"A": {RCode: "NXDOMAIN"}, "AAAA": {RCode: "NXDOMAIN"}}))
	assert.False(t, hasNoAddress(recs{"A": {RCode: "NOERROR", RData: []string{"192.0.2.1"}}}))
	assert.False(t, hasNoAddress(recs{"AAAA": {RCode: "NOERROR", RData: []string{"2001:db8::1"}}}), "an IPv6-only host exists")
	assert.False(t, hasNoAddress(recs{"A": {ErrorMessage: "i/o timeout"}}), "an unanswered lookup says nothing")
	assert.False(t, hasNoAddress(recs{"A": {RCode: "SERVFAIL"}}))
}

func TestRecordField(t *testing.T) {
	// Measured: _mta-sts.cloudflare.com and _smtp._tls.microsoft.com, which
	// leave out the space after the delimiter, 2026-12-22.
	assert.Equal(t, "1769609691387", recordField("v=STSv1;id=1769609691387;", "id"))
	assert.Equal(t, "https://tlsrpt.azurewebsites.net/report", recordField("v=TLSRPTv1;rua=https://tlsrpt.azurewebsites.net/report", "rua"))

	// Synthetic: RFC 8460 section 3 allows several destinations, and a URI may
	// itself hold an equals sign.
	txt := "v=TLSRPTv1; rua=mailto:a@example.com,https://r.example.com/?k=v ; rua=mailto:second@example.com"
	assert.Equal(t, "mailto:a@example.com,https://r.example.com/?k=v", recordField(txt, "rua"))
	assert.Equal(t, "", recordField(txt, "id"))
	assert.Equal(t, "", recordField("", "id"))
}

func TestParseMtaStsPolicy(t *testing.T) {
	// Measured: https://mta-sts.yahoo.com/.well-known/mta-sts.txt, read with
	// curl, 2026-12-22.
	measured, err := parseMtaStsPolicy("version: STSv1\nmode: testing\nmx: *.am0.yahoodns.net\nmx: *.mail.gm0.yahoodns.net\nmx: *.mail.am0.yahoodns.net\nmax_age: 86400\n")
	require.NoError(t, err)
	assert.Equal(t, "testing", measured.mode)
	assert.Equal(t, int64(86400), measured.maxAge)
	assert.Equal(t, []string{"*.am0.yahoodns.net", "*.mail.gm0.yahoodns.net", "*.mail.am0.yahoodns.net"}, measured.mx)

	// Synthetic: the example of RFC 8461 section 3.2, with its CRLF endings.
	policy, err := parseMtaStsPolicy("version: STSv1\r\nmode: enforce\r\nmx: mail.example.com\r\nmx: *.example.net\r\nmx: backupmx.example.com\r\nmax_age: 604800\r\n")
	require.NoError(t, err)
	assert.Equal(t, "STSv1", policy.version)
	assert.Equal(t, "enforce", policy.mode)
	assert.Equal(t, int64(604800), policy.maxAge)
	assert.Equal(t, []string{"mail.example.com", "*.example.net", "backupmx.example.com"}, policy.mx)

	// Synthetic: only the first entry of a repeated key counts, and unknown
	// keys are ignored, so neither can turn a testing policy into enforce.
	policy, err = parseMtaStsPolicy("version: STSv1\nmode: testing\nmode: enforce\nfuture: x\nmx:mail.example.com\nmax_age: 1")
	require.NoError(t, err)
	assert.Equal(t, "testing", policy.mode)

	// Synthetic: a domain that withdraws its policy needs no mx entry.
	policy, err = parseMtaStsPolicy("version: STSv1\nmode: none\nmax_age: 0")
	require.NoError(t, err)
	assert.Equal(t, "none", policy.mode)
	assert.Empty(t, policy.mx)

	// Synthetic: files senders reject.
	for name, raw := range map[string]string{
		"html page":        "<html><body>Not found</body></html>",
		"no version":       "mode: enforce\nmx: a.example.com\nmax_age: 1",
		"unknown mode":     "version: STSv1\nmode: strict\nmx: a.example.com\nmax_age: 1",
		"enforce, no mx":   "version: STSv1\nmode: enforce\nmax_age: 1",
		"no max_age":       "version: STSv1\nmode: enforce\nmx: a.example.com",
		"negative max_age": "version: STSv1\nmode: enforce\nmx: a.example.com\nmax_age: -1",
		"max_age too long": "version: STSv1\nmode: enforce\nmx: a.example.com\nmax_age: 31557601",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parseMtaStsPolicy(raw)
			assert.Error(t, err)
		})
	}
}

func TestFetchMtaStsPolicy(t *testing.T) {
	// Synthetic: one path per answer a policy host can give.
	const body = "version: STSv1\nmode: enforce\nmx: a.example.com\nmax_age: 1"
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) })
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ok", http.StatusFound) })
	mux.HandleFunc("/broken", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	mux.HandleFunc("/busy", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) })
	mux.HandleFunc("/large", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("a", mtaStsMaxPolicy+1)))
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	client := newMtaStsClient()
	client.Transport = srv.Client().Transport

	raw, err := fetchMtaStsPolicy(client, srv.URL+"/ok")
	require.NoError(t, err)
	assert.Equal(t, body, string(raw))

	raw, err = fetchMtaStsPolicy(client, srv.URL+"/missing")
	require.NoError(t, err)
	assert.Nil(t, raw)

	raw, err = fetchMtaStsPolicy(client, srv.URL+"/redirect")
	require.NoError(t, err)
	assert.Nil(t, raw, "a policy behind a redirect does not count")

	_, err = fetchMtaStsPolicy(client, srv.URL+"/broken")
	assert.ErrorIs(t, err, llx.ErrTargetUnavailable)
	_, err = fetchMtaStsPolicy(client, srv.URL+"/busy")
	assert.ErrorIs(t, err, llx.ErrTooManyRequests)
	_, err = fetchMtaStsPolicy(client, srv.URL+"/large")
	assert.ErrorIs(t, err, llx.ErrMalformedData)

	// the test server's certificate is not trusted by a default client
	_, err = fetchMtaStsPolicy(newMtaStsClient(), srv.URL+"/ok")
	assert.Error(t, err, "a policy host with an invalid certificate is not a host without a policy")

	srv.Close()
	_, err = fetchMtaStsPolicy(client, srv.URL+"/ok")
	assert.ErrorIs(t, err, llx.ErrTargetUnavailable)
}
