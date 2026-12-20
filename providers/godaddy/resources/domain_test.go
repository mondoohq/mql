// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/godaddy/connection"
)

func testConn(t *testing.T, srv *httptest.Server) *connection.GodaddyConnection {
	t.Helper()
	t.Setenv(connection.EnvToken, "")
	conn, err := connection.NewGodaddyConnection(1, &inventory.Asset{}, &inventory.Config{
		Credentials: []*vault.Credential{vault.NewPasswordCredential("k", "s")},
		Options:     map[string]string{connection.OptionBaseURL: srv.URL},
	})
	require.NoError(t, err)
	conn.SetSleep(func(time.Duration) {})
	return conn
}

// Synthetic: from https://developer.godaddy.com/openapi/domains-v1.json (DomainSummary schema, GET /v1/domains with includes=nameServers); no target showed this.
const domainSummaryFixture = `{
	"domain": "example.com",
	"domainId": 1002345678,
	"status": "ACTIVE",
	"createdAt": "2019-03-04T17:12:45.000Z",
	"expires": "2027-03-04T17:12:45.000Z",
	"renewAuto": true,
	"renewable": true,
	"renewDeadline": "2027-04-18T17:12:45.000Z",
	"locked": true,
	"transferProtected": false,
	"expirationProtected": false,
	"holdRegistrar": false,
	"privacy": true,
	"exposeWhois": false,
	"nameServers": ["ns51.domaincontrol.com", "ns52.domaincontrol.com"],
	"authCode": "SECRET-AUTH-CODE",
	"contactRegistrant": {"nameFirst": "Ada", "email": "dev@example.com"}
}`

func TestDomainSummaryDecode(t *testing.T) {
	var d domainSummary
	require.NoError(t, json.Unmarshal([]byte(domainSummaryFixture), &d))

	assert.Equal(t, "example.com", d.Domain)
	assert.Equal(t, int64(1002345678), int64(d.DomainID))
	assert.Equal(t, "ACTIVE", d.Status)
	assert.True(t, d.RenewAuto)
	assert.True(t, d.Renewable)
	assert.True(t, d.Locked)
	assert.False(t, d.TransferProtected)
	assert.True(t, d.Privacy)
	assert.Equal(t, []string{"ns51.domaincontrol.com", "ns52.domaincontrol.com"}, d.NameServers)

	exp := parseTime(d.Expires)
	require.NotNil(t, exp)
	assert.Equal(t, time.Date(2027, 3, 4, 17, 12, 45, 0, time.UTC), exp.UTC())
	require.NotNil(t, parseTime(d.RenewDeadline))

	// The fixture carries no transferAwayEligibleAt: it must be null, not year 1.
	assert.Nil(t, parseTime(d.TransferAwayEligibleAt))

	// The authCode and contacts are in the payload but have no field to land in.
	raw, err := json.Marshal(d)
	require.NoError(t, err)
	assert.NotContains(t, string(raw), "SECRET-AUTH-CODE")
	assert.NotContains(t, string(raw), "dev@example.com")
}

func TestDomainIdAsFloat(t *testing.T) {
	// Synthetic: the spec types domainId as number (double); a value with a
	// fraction part must still decode rather than fail the whole listing.
	var d domainSummary
	require.NoError(t, json.Unmarshal([]byte(`{"domain":"a.com","domainId":1.0e9}`), &d))
	assert.Equal(t, int64(1000000000), int64(d.DomainID))
}

func TestParseTime(t *testing.T) {
	assert.Nil(t, parseTime(""))
	assert.Nil(t, parseTime("not a date"))
	got := parseTime("2026-06-12T10:02:10Z")
	require.NotNil(t, got)
	assert.Equal(t, 2026, got.Year())
}

func TestUsesGodaddyDNS(t *testing.T) {
	assert.True(t, usesGodaddyDNS([]string{"ns51.domaincontrol.com", "NS52.DomainControl.com."}))
	assert.False(t, usesGodaddyDNS([]string{"ns51.domaincontrol.com", "ns1.example.net"}), "split delegation is not GoDaddy DNS")
	assert.False(t, usesGodaddyDNS([]string{"evil-domaincontrol.com"}), "a lookalike suffix does not count")
	assert.False(t, usesGodaddyDNS(nil), "no name servers is not GoDaddy DNS")
}

func domainsPage(names ...string) []map[string]any {
	res := []map[string]any{}
	for _, n := range names {
		res = append(res, map[string]any{"domain": n, "status": "ACTIVE"})
	}
	return res
}

// Synthetic: pagination per https://developer.godaddy.com/en/docs/api-users/pagination (marker is the last domain of the previous page; a short page is the last).
func TestListDomainsFollowsMarker(t *testing.T) {
	var markers []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/v1/domains", r.URL.Path)
		assert.Equal(t, "nameServers", r.URL.Query().Get("includes"), "never asks for authCode or contacts")
		marker := r.URL.Query().Get("marker")
		markers = append(markers, marker)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		var page []map[string]any
		switch marker {
		case "":
			for i := 0; i < limit; i++ {
				page = append(page, map[string]any{"domain": "d" + strconv.Itoa(1000+i) + ".com"})
			}
		case "d" + strconv.Itoa(1000+limit-1) + ".com":
			page = domainsPage("zz.com")
		default:
			t.Errorf("unexpected marker %q", marker)
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer srv.Close()

	list, err := listDomains(context.Background(), testConn(t, srv))
	require.NoError(t, err)
	assert.Len(t, list, domainsPageSize+1)
	assert.Equal(t, "zz.com", list[len(list)-1].Domain)
	assert.Len(t, markers, 2)
}

func TestListDomainsStopsOnStuckMarker(t *testing.T) {
	// Synthetic: a server that ignores the marker and keeps returning the same
	// full page must not repeat domains until the page cap.
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		page := make([]map[string]any, domainsPageSize)
		for i := range page {
			page[i] = map[string]any{"domain": "same.com"}
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer srv.Close()

	_, err := listDomains(context.Background(), testConn(t, srv))
	require.Error(t, err)
	assert.Equal(t, 2, calls)
}

func TestListDomainsEmptyAccount(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()
	list, err := listDomains(context.Background(), testConn(t, srv))
	require.NoError(t, err)
	assert.Empty(t, list)
}

// Synthetic: from https://developer.godaddy.com/openapi/domains-v1.json (DNSRecord schema); no target showed this.
const recordsFixture = `[
	{"type":"A","name":"@","data":"192.0.2.1","ttl":600},
	{"type":"A","name":"@","data":"192.0.2.2","ttl":600},
	{"type":"MX","name":"@","data":"mx1.example.net","ttl":3600,"priority":10},
	{"type":"MX","name":"@","data":"mx1.example.net","ttl":3600,"priority":20},
	{"type":"SRV","name":"@","data":"sip.example.com","ttl":3600,"priority":10,"weight":5,"port":5060,"service":"_sip","protocol":"_tcp"},
	{"type":"TXT","name":"@","data":"v=spf1 include:secureserver.net -all","ttl":3600}
]`

func TestDNSRecordDecode(t *testing.T) {
	var recs []dnsRecord
	require.NoError(t, json.Unmarshal([]byte(recordsFixture), &recs))
	require.Len(t, recs, 6)
	srv := recs[4]
	assert.Equal(t, "SRV", srv.Type)
	assert.Equal(t, int64(5060), srv.Port)
	assert.Equal(t, int64(5), srv.Weight)
	assert.Equal(t, "_sip", srv.Service)
	assert.Equal(t, "_tcp", srv.Protocol)
	assert.Equal(t, int64(10), recs[2].Priority)
}

func TestRecordInt(t *testing.T) {
	// Synthetic: records of each kind from recordsFixture; no target showed this.
	var recs []dnsRecord
	require.NoError(t, json.Unmarshal([]byte(recordsFixture), &recs))
	a, mx, srv, txt := recs[0], recs[2], recs[4], recs[5]

	assert.Nil(t, recordInt(a.Type, recordPriorityTypes, a.Priority).Value, "an A record has no priority")
	assert.Nil(t, recordInt(txt.Type, recordSrvTypes, txt.Port).Value, "a TXT record has no port")
	assert.Equal(t, int64(10), recordInt(mx.Type, recordPriorityTypes, mx.Priority).Value)
	assert.Nil(t, recordInt(mx.Type, recordSrvTypes, mx.Weight).Value, "an MX record has no weight")
	assert.Equal(t, int64(10), recordInt(srv.Type, recordPriorityTypes, srv.Priority).Value)
	assert.Equal(t, int64(5), recordInt(srv.Type, recordSrvTypes, srv.Weight).Value)
	assert.Equal(t, int64(5060), recordInt(srv.Type, recordSrvTypes, srv.Port).Value)
	assert.Equal(t, int64(0), recordInt("mx", recordPriorityTypes, 0).Value, "priority 0 on an MX record is a real value")
}

func TestFindDomain(t *testing.T) {
	// Synthetic: a listing of two domains; no target showed this.
	a := &mqlGodaddyDomain{Name: plugin.TValue[string]{Data: "example.com"}}
	b := &mqlGodaddyDomain{Name: plugin.TValue[string]{Data: "example.org"}}
	list := []any{a, b}
	assert.Same(t, b, findDomain(list, "example.org"))
	assert.Same(t, a, findDomain(list, " Example.COM. "), "names are case-insensitive and may end in a dot")
	assert.Nil(t, findDomain(list, "example.net"))
	assert.Nil(t, findDomain(nil, "example.com"))
}

func TestRecordIDsAreDistinct(t *testing.T) {
	var recs []dnsRecord
	require.NoError(t, json.Unmarshal([]byte(recordsFixture), &recs))
	seen := map[string]bool{}
	for _, r := range recs {
		id := recordID("example.com", r)
		assert.False(t, seen[id], "duplicate id %s", id)
		seen[id] = true
	}
	// The same record in two domains must not share an id either.
	assert.NotEqual(t, recordID("a.com", recs[0]), recordID("b.com", recs[0]))
}

func TestListRecordsPaginates(t *testing.T) {
	var offsets []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/v1/domains/example.com/records", r.URL.Path)
		offset := r.URL.Query().Get("offset")
		offsets = append(offsets, offset)
		var page []map[string]any
		switch offset {
		case "0":
			for i := 0; i < recordsPageSize; i++ {
				page = append(page, map[string]any{"type": "A", "name": "h" + strconv.Itoa(i), "data": "192.0.2.1"})
			}
		case strconv.Itoa(recordsPageSize):
			page = []map[string]any{{"type": "TXT", "name": "@", "data": "last"}}
		default:
			t.Errorf("unexpected offset %q", offset)
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer srv.Close()

	recs, err := listRecords(context.Background(), testConn(t, srv), "example.com")
	require.NoError(t, err)
	assert.Len(t, recs, recordsPageSize+1)
	assert.Equal(t, []string{"0", strconv.Itoa(recordsPageSize)}, offsets)
}

func TestListRecordsStopsWhenOffsetIgnored(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		page := make([]map[string]any, recordsPageSize)
		for i := range page {
			page[i] = map[string]any{"type": "A", "name": "h" + strconv.Itoa(i), "data": "192.0.2.1"}
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer srv.Close()

	_, err := listRecords(context.Background(), testConn(t, srv), "example.com")
	require.Error(t, err)
	assert.Equal(t, 2, calls)
}

// Synthetic: from https://developer.godaddy.com/openapi/domains-v2.json (DomainDetailV2 with includes=dnssecRecords,registryStatusCodes); no target showed this.
const domainDetailV2Fixture = `{
	"domainId": "a1b2c3",
	"domain": "example.com",
	"status": "ACTIVE",
	"authCode": "SECRET-AUTH-CODE",
	"dnssecRecords": [
		{"algorithm":"ECDSAP256SHA256","keyTag":2371,"digestType":"SHA256","digest":"1F987CC6583E92DF0890718C42","flags":"KSK","publicKey":"pk","maxSignatureLife":86400}
	],
	"registryStatusCodes": ["CLIENT_TRANSFER_PROHIBITED","CLIENT_DELETE_PROHIBITED"]
}`

func TestDomainDetailV2(t *testing.T) {
	var gotPath, gotIncludes string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotIncludes = r.URL.Query().Get("includes")
		_, _ = w.Write([]byte(domainDetailV2Fixture))
	}))
	defer srv.Close()

	d, err := getDomainDetailV2(context.Background(), testConn(t, srv), "1e8a4b2c-7f3d-4c91-b60e-2f5d8c9a1b34", "example.com")
	require.NoError(t, err)
	assert.Equal(t, "/v2/customers/1e8a4b2c-7f3d-4c91-b60e-2f5d8c9a1b34/domains/example.com", gotPath)
	assert.Equal(t, "dnssecRecords,registryStatusCodes", gotIncludes, "contacts are never requested")
	assert.Equal(t, []string{"CLIENT_TRANSFER_PROHIBITED", "CLIENT_DELETE_PROHIBITED"}, d.RegistryStatusCodes)

	dicts := dnssecRecordsToDicts(d.DNSSECRecords)
	require.Len(t, dicts, 1)
	ds := dicts[0].(map[string]any)
	assert.Equal(t, int64(2371), ds["keyTag"])
	assert.Equal(t, "ECDSAP256SHA256", ds["algorithm"])
	assert.Equal(t, "SHA256", ds["digestType"])
	assert.Equal(t, "KSK", ds["flags"])
	assert.NotContains(t, ds, "publicKey")
}

func TestDomainDetailV2WithoutDNSSEC(t *testing.T) {
	// Synthetic: a domain without DS records omits dnssecRecords; no target showed this.
	var d domainDetailV2
	require.NoError(t, json.Unmarshal([]byte(`{"domain":"example.com","status":"ACTIVE"}`), &d))
	assert.Equal(t, []any{}, dnssecRecordsToDicts(d.DNSSECRecords), "an empty list, not null")
}

func TestGetForwards(t *testing.T) {
	t.Run("decodes the forwarding rules", func(t *testing.T) {
		var gotPath, gotSubs string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotSubs = r.URL.Query().Get("includeSubs")
			// Synthetic: from https://developer.godaddy.com/openapi/domains-v2.json (DomainForwarding schema); no target showed this.
			_, _ = w.Write([]byte(`[
				{"fqdn":"example.com","type":"REDIRECT_PERMANENT","url":"https://www.example.com"},
				{"fqdn":"old.example.com","type":"MASKED","url":"http://legacy.example.net","mask":{"title":"Legacy"}}
			]`))
		}))
		defer srv.Close()

		list, err := getForwards(context.Background(), testConn(t, srv), "cust-uuid", "example.com")
		require.NoError(t, err)
		assert.Equal(t, "/v2/customers/cust-uuid/domains/forwards/example.com", gotPath)
		assert.Equal(t, "true", gotSubs)
		require.Len(t, list, 2)
		assert.Equal(t, "MASKED", list[1].Type)
		assert.Equal(t, "http://legacy.example.net", list[1].URL)
	})

	t.Run("404 means no forwarding", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"NOT_FOUND","message":"Forwarding not found"}`))
		}))
		defer srv.Close()

		list, err := getForwards(context.Background(), testConn(t, srv), "cust-uuid", "example.com")
		require.NoError(t, err)
		assert.Empty(t, list)
		assert.NotNil(t, list)
	})

	t.Run("403 stays an error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"ACCESS_DENIED","message":"Authenticated user is not allowed access"}`))
		}))
		defer srv.Close()

		_, err := getForwards(context.Background(), testConn(t, srv), "cust-uuid", "example.com")
		require.Error(t, err)
	})
}
