// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	domain "github.com/scaleway/scaleway-sdk-go/api/domain/v2beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDomainArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/domains-and-dns/#path-domains-list-domains
	var resp domain.ListDomainsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"total_count":2,"domains":[
		{"domain":"example.com","project_id":"proj-1","organization_id":"org-1","auto_renew_status":"enabled",
		 "dnssec_status":"enabled","epp_code":["clientTransferProhibited","clientDeleteProhibited"],
		 "expired_at":"2027-06-01T00:00:00Z","updated_at":"2026-06-01T00:00:00Z","created_at":"2020-06-01T00:00:00Z",
		 "registrar":"SCALEWAY","is_external":false,"status":"active","pending_trade":false},
		{"domain":"other.org","project_id":"proj-1","auto_renew_status":"disabling","dnssec_status":"enabling",
		 "epp_code":["clientDeleteProhibited"],"expired_at":null,"registrar":"OTHER","is_external":true,"status":"active","pending_trade":true}
	]}`), &resp))

	locked := domainArgs(resp.Domains[0])
	assert.Equal(t, "example.com", locked["name"].Value)
	assert.Equal(t, true, locked["dnssecEnabled"].Value)
	assert.Equal(t, true, locked["autoRenewEnabled"].Value)
	assert.Equal(t, true, locked["transferLocked"].Value)
	assert.Equal(t, []any{"clientTransferProhibited", "clientDeleteProhibited"}, locked["eppCodes"].Value)
	assert.Equal(t, time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC), *locked["expiresAt"].Value.(*time.Time))

	// Synthetic: still being enabled is not enabled; a delete lock is no
	// transfer lock.
	open := domainArgs(resp.Domains[1])
	assert.Equal(t, "enabling", open["dnssecStatus"].Value)
	assert.Equal(t, false, open["dnssecEnabled"].Value)
	assert.Equal(t, false, open["autoRenewEnabled"].Value)
	assert.Equal(t, false, open["transferLocked"].Value)
	assert.Equal(t, true, open["external"].Value)
	assert.Equal(t, true, open["pendingTrade"].Value)
	assert.Nil(t, open["expiresAt"].Value)
}

func TestDNSZoneArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/domains-and-dns/#path-dns-zones-list-dns-zones
	var resp domain.ListDNSZonesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"total_count":2,"dns_zones":[
		{"domain":"example.com","subdomain":"","ns":["ns0.dom.scw.cloud","ns1.dom.scw.cloud"],
		 "ns_default":["ns0.dom.scw.cloud","ns1.dom.scw.cloud"],"ns_master":[],"status":"active","message":null,
		 "updated_at":"2026-06-01T00:00:00Z","project_id":"proj-1","linked_products":["vpc"]},
		{"domain":"example.com","subdomain":"www","ns":["ns1.other.net"],"ns_default":["ns0.dom.scw.cloud"],
		 "ns_master":["192.0.2.53"],"status":"error","message":"zone transfer failed","project_id":"proj-1","linked_products":[]}
	]}`), &resp))

	apex := dnsZoneArgs(resp.DNSZones[0])
	assert.Equal(t, "example.com", apex["name"].Value)
	assert.Equal(t, "", apex["subdomain"].Value)
	assert.Equal(t, []any{"ns0.dom.scw.cloud", "ns1.dom.scw.cloud"}, apex["nameservers"].Value)
	assert.Equal(t, []any{"vpc"}, apex["linkedProducts"].Value)
	assert.Equal(t, "", apex["message"].Value)

	www := dnsZoneArgs(resp.DNSZones[1])
	assert.Equal(t, "www.example.com", www["name"].Value)
	assert.Equal(t, "example.com", www["domainName"].Value)
	assert.Equal(t, []any{"192.0.2.53"}, www["primaryNameservers"].Value)
	assert.Equal(t, "zone transfer failed", www["message"].Value)
	// The domain's own zone and a subdomain's zone are two resources.
	assert.NotEqual(t, apex["__id"].Value, www["__id"].Value)
}

func TestDomainAndZoneArgsWithoutStatus(t *testing.T) {
	// Synthetic: answers without statuses, which the SDK fills with its
	// placeholders "status_unknown", "feature_status_unknown" and "unknown"; no
	// target showed this.
	var d domain.DomainSummary
	require.NoError(t, json.Unmarshal([]byte(`{"domain":"example.com","status":"","dnssec_status":"","auto_renew_status":""}`), &d))
	args := domainArgs(&d)
	assert.Equal(t, "", args["status"].Value)
	assert.Equal(t, "", args["dnssecStatus"].Value)
	assert.Equal(t, "", args["autoRenewStatus"].Value)
	assert.Equal(t, false, args["dnssecEnabled"].Value)

	var z domain.DNSZone
	require.NoError(t, json.Unmarshal([]byte(`{"domain":"example.com","status":""}`), &z))
	assert.Equal(t, "", dnsZoneArgs(&z)["status"].Value)
}
