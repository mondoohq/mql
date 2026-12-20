// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: from fly-go v0.12.23 schema.graphql, type IPAddress and enum
// IPAddressType (private_v6, shared_v4, v4, v6).
func TestIPAddressRecordDecodes(t *testing.T) {
	var rec ipAddressRecord
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "ip_1", "address": "fdaa:0:1234::3", "type": "private_v6", "region": "global",
		"createdAt": "2026-09-01T00:00:00Z", "serviceName": "my-app",
		"network": {"name": "internal"}
	}`), &rec))
	assert.Equal(t, "private_v6", rec.Type)
	assert.Equal(t, "internal", rec.Network.Name)
	assert.Equal(t, "my-app", *rec.ServiceName)
	assert.False(t, isPublicIPType(rec.Type))
}

func TestIsPublicIPType(t *testing.T) {
	// Synthetic: the four IPAddressType values in fly-go schema.graphql.
	assert.True(t, isPublicIPType("v4"))
	assert.True(t, isPublicIPType("v6"))
	assert.True(t, isPublicIPType("shared_v4"))
	assert.False(t, isPublicIPType("private_v6"))
	// Synthetic: an unknown future type fails safe as public.
	assert.True(t, isPublicIPType("egress_v4"))
}

// Synthetic: from fly-go v0.12.23 schema.graphql, type AppCertificate and its
// issued connection of Certificate { type expiresAt }.
func TestCertificateRecordDecodes(t *testing.T) {
	var rec certificateRecord
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "cert_1", "hostname": "www.example.com", "createdAt": "2026-01-01T00:00:00Z",
		"clientStatus": "Ready", "isConfigured": true, "check": true,
		"isAcmeDnsConfigured": false, "isAcmeAlpnConfigured": true, "isAcmeHttpConfigured": true,
		"isApex": false, "isWildcard": false, "certificateAuthority": "lets_encrypt",
		"source": "fly", "dnsProvider": "cloudflare",
		"dnsValidationHostname": "_acme-challenge.www.example.com",
		"dnsValidationTarget": "www.example.com.x1y2.flydns.net",
		"dnsValidationInstructions": "CNAME _acme-challenge.www.example.com => www.example.com.x1y2.flydns.net.",
		"issued": {"nodes": [
			{"type": "ecdsa", "expiresAt": "2027-03-01T00:00:00Z"},
			{"type": "rsa", "expiresAt": "2027-02-15T00:00:00Z"}
		]}
	}`), &rec))
	assert.Equal(t, "Ready", rec.ClientStatus)
	assert.True(t, rec.IsConfigured)
	assert.True(t, rec.IsAcmeALPNConfigured)
	assert.False(t, rec.IsAcmeDNSConfigured)
	assert.Equal(t, "lets_encrypt", *rec.CertificateAuthority)
	assert.Equal(t, "www.example.com.x1y2.flydns.net", rec.DNSValidationTarget)
	require.Len(t, rec.Issued.Nodes, 2)

	exp := earliestExpiry(rec.Issued.Nodes)
	require.NotNil(t, exp)
	assert.Equal(t, time.Date(2027, 2, 15, 0, 0, 0, 0, time.UTC), *exp)
}

func TestEarliestExpiry(t *testing.T) {
	// Synthetic: a certificate awaiting configuration has nothing issued, so
	// its expiry is null rather than the zero time.
	assert.Nil(t, earliestExpiry(nil))
	// Synthetic: an unreadable expiry is skipped, not read as year 1.
	got := earliestExpiry([]issuedCertificate{{Type: "rsa", ExpiresAt: "garbage"}, {Type: "ecdsa", ExpiresAt: "2027-05-01T00:00:00Z"}})
	require.NotNil(t, got)
	assert.Equal(t, 2027, got.Year())
}

// Synthetic: issued expiries are normalized to RFC 3339 in UTC, and an absent
// or unreadable expiry is null rather than an empty or raw string.
func TestIssuedToDicts(t *testing.T) {
	got := issuedToDicts([]issuedCertificate{
		{Type: "rsa", ExpiresAt: "2027-02-15T01:00:00+01:00"},
		{Type: "ecdsa", ExpiresAt: ""},
		{Type: "ecdsa", ExpiresAt: "garbage"},
	})
	assert.Equal(t, []any{
		map[string]any{"type": "rsa", "expiresAt": "2027-02-15T00:00:00Z"},
		map[string]any{"type": "ecdsa", "expiresAt": nil},
		map[string]any{"type": "ecdsa", "expiresAt": nil},
	}, got)
}

// Synthetic: a certificate whose first issued page is full follows the issued
// connection through app.certificate(hostname), and the earliest expiry comes
// from the later page.
func TestCertificatesFollowIssuedPages(t *testing.T) {
	var issuedAfters []any
	runtime := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		if strings.Contains(req.Query, "certificate(hostname") {
			assert.Equal(t, "www.example.com", req.Variables["hostname"])
			issuedAfters = append(issuedAfters, req.Variables["after"])
			_, _ = io.WriteString(w, `{"data":{"app":{"certificate":{"issued":{"nodes":[{"type":"ecdsa","expiresAt":"2027-01-10T00:00:00Z"}],"pageInfo":{"hasNextPage":false,"endCursor":"i2"}}}}}}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"app":{"certificates":{"nodes":[
			{"id":"cert_1","hostname":"www.example.com","issued":{"nodes":[{"type":"rsa","expiresAt":"2027-03-01T00:00:00Z"}],"pageInfo":{"hasNextPage":true,"endCursor":"i1"}}}
		],"pageInfo":{"hasNextPage":false}}}}}`)
	})

	app := &mqlFlyioApp{MqlRuntime: runtime, Name: plugin.TValue[string]{Data: "web", State: plugin.StateIsSet}}
	certs, err := app.certificates()
	require.NoError(t, err)
	require.Len(t, certs, 1)
	cert := certs[0].(*mqlFlyioCertificate)
	assert.Len(t, cert.Issued.Data, 2)
	assert.Equal(t, time.Date(2027, 1, 10, 0, 0, 0, 0, time.UTC), *cert.ExpiresAt.Data)
	assert.Equal(t, []any{"i1"}, issuedAfters)
}

// Synthetic: fly-go schema.graphql App.sharedIpAddress (String, nullable). An
// app with only the shared IPv4 is public; one with only a Flycast address
// and no shared IPv4 is not, and its sharedIpAddress is null.
func TestAppSharedIPAndIsPublic(t *testing.T) {
	cases := []struct {
		name       string
		shared     string
		ips        string
		wantShared string
		wantPublic bool
	}{
		{"shared only", `"137.66.1.1"`, `[]`, "137.66.1.1", true},
		{"flycast only", `null`, `[{"id":"ip_1","address":"fdaa::3","type":"private_v6"}]`, "", false},
		{"dedicated v6", `null`, `[{"id":"ip_2","address":"2a09::1","type":"v6"}]`, "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			calls := 0
			runtime := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
				calls++
				_, _ = io.WriteString(w, `{"data":{"app":{"sharedIpAddress":`+c.shared+`,
					"ipAddresses":{"nodes":`+c.ips+`,"pageInfo":{"hasNextPage":false}},
					"certificates":{"nodes":[],"pageInfo":{"hasNextPage":false}}}}}`)
			})
			app := &mqlFlyioApp{MqlRuntime: runtime, Name: plugin.TValue[string]{Data: "web", State: plugin.StateIsSet}}
			public, err := app.isPublic()
			require.NoError(t, err)
			assert.Equal(t, c.wantPublic, public)
			shared := app.GetSharedIpAddress()
			require.NoError(t, shared.Error)
			assert.Equal(t, c.wantShared == "", shared.IsNull())
			assert.Equal(t, c.wantShared, shared.Data)
			_, err = app.certificates()
			require.NoError(t, err)
			// The shared address, the IP addresses and the certificates come
			// from one request.
			assert.Equal(t, 1, calls)
		})
	}
}

// Synthetic: an app whose first page of IP addresses is full continues with
// the IP address query from the cursor the combined query returned.
func TestAppIPAddressesFollowPages(t *testing.T) {
	var afters []any
	runtime := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		if strings.Contains(req.Query, "sharedIpAddress") {
			_, _ = io.WriteString(w, `{"data":{"app":{"sharedIpAddress":null,
				"ipAddresses":{"nodes":[{"id":"ip_1","address":"fdaa::3","type":"private_v6"}],"pageInfo":{"hasNextPage":true,"endCursor":"c1"}},
				"certificates":{"nodes":[],"pageInfo":{"hasNextPage":false}}}}}`)
			return
		}
		afters = append(afters, req.Variables["after"])
		_, _ = io.WriteString(w, `{"data":{"app":{"ipAddresses":{"nodes":[{"id":"ip_2","address":"2a09::1","type":"v6"}],"pageInfo":{"hasNextPage":false,"endCursor":"c2"}}}}}`)
	})
	app := &mqlFlyioApp{MqlRuntime: runtime, Name: plugin.TValue[string]{Data: "web", State: plugin.StateIsSet}}
	ips, err := app.ipAddresses()
	require.NoError(t, err)
	require.Len(t, ips, 2)
	assert.Equal(t, "ip_2", ips[1].(*mqlFlyioIpAddress).Id.Data)
	assert.Equal(t, []any{"c1"}, afters)
}
