// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// domainRoutes answers two domains, one with a hosted zone.
// Synthetic: from https://eu.api.ovh.com/1.0/domain.json
// (domain.DomainServiceWithIAM, domain.ZoneWithIAM, domain.zone.Dnssec); no
// target showed this.
func domainRoutes() map[string]apiRoute {
	return map[string]apiRoute{
		"/domain": ok(`["example.com","example.org"]`),
		"/domain/example.com": ok(`{"domain":"example.com","state":"ok","suspensionState":"not_suspended",
			"transferLockStatus":"locked","dnssecState":"enabled","dnssecSupported":true,"nameServerType":"hosted",
			"nameServers":[{"id":1,"nameServer":"dns1.ovh.net","nameServerType":"hosted"},{"id":2,"nameServer":"ns1.ovh.net","nameServerType":"hosted"}],
			"renewalState":"automatic_renew","owoSupported":true,"offer":"gold",
			"expirationDate":"2026-03-14T00:00:00+01:00","renewalDate":"2026-02-14T00:00:00+01:00","lastUpdate":"2024-03-14T10:00:00+01:00",
			"iam":{"id":"d1","urn":"urn:v1:eu:resource:domain:example.com","tags":{"team":"web"}}}`),
		"/domain/example.org": ok(`{"domain":"example.org","state":"ok","suspensionState":"not_suspended",
			"transferLockStatus":"unlocked","dnssecState":"disabled","dnssecSupported":true,"nameServerType":"external",
			"nameServers":[{"id":3,"nameServer":"ns1.example.net","nameServerType":"external"}],
			"renewalState":"manual_renew","owoSupported":false,"offer":"gold",
			"expirationDate":"2025-01-01T00:00:00+01:00","renewalDate":"2025-01-01T00:00:00+01:00","lastUpdate":"2024-01-01T00:00:00+01:00","iam":null}`),
		"/domain/zone": ok(`["example.com"]`),
		"/domain/zone/example.com": ok(`{"name":"example.com","dnssecSupported":true,"dnssecActivated":true,"hasDnsAnycast":false,
			"nameServers":["dns1.ovh.net","ns1.ovh.net"],"lastUpdate":"2024-03-14T10:00:00+01:00",
			"iam":{"id":"z1","urn":"urn:v1:eu:resource:dnsZone:example.com"}}`),
		"/domain/zone/example.com/dnssec": ok(`{"status":"enabled"}`),
	}
}

func TestDomains(t *testing.T) {
	runtime, _ := newTestRuntime(t, domainRoutes())
	domains := newRoot(t, runtime).GetDomains()
	require.NoError(t, domains.Error)
	require.Len(t, domains.Data, 2)

	com := domains.Data[0].(*mqlOvhcloudDomain)
	assert.Equal(t, []any{"dns1.ovh.net", "ns1.ovh.net"}, com.NameServers.Data)
	assert.Equal(t, map[string]any{"team": "web"}, com.Tags.Data)
	locked := com.GetIsTransferLocked()
	require.NoError(t, locked.Error)
	assert.True(t, locked.Data)
	zone := com.GetDnsZone()
	require.NoError(t, zone.Error)
	require.NotNil(t, zone.Data)
	assert.True(t, zone.Data.DnssecActivated.Data)
	status := zone.Data.GetDnssecStatus()
	require.NoError(t, status.Error)
	assert.Equal(t, "enabled", status.Data)

	org := domains.Data[1].(*mqlOvhcloudDomain)
	locked = org.GetIsTransferLocked()
	require.NoError(t, locked.Error)
	assert.False(t, locked.Data)
	assert.Equal(t, "", org.Urn.Data)
	zone = org.GetDnsZone()
	require.NoError(t, zone.Error)
	assert.Nil(t, zone.Data)
	assert.True(t, org.DnsZone.IsNull())
}

func TestDnsZoneWithoutDNSSECSupport(t *testing.T) {
	// Synthetic: a zone whose registry has no DNSSEC answers 404 on
	// /dnssec; no target showed this.
	runtime, _ := newTestRuntime(t, map[string]apiRoute{
		"/domain/zone":            ok(`["example.io"]`),
		"/domain/zone/example.io": ok(`{"name":"example.io","dnssecSupported":false,"dnssecActivated":false,"nameServers":[]}`),
	})
	zones := newRoot(t, runtime).GetDnsZones()
	require.NoError(t, zones.Error)
	require.Len(t, zones.Data, 1)
	z := zones.Data[0].(*mqlOvhcloudDomainZone)
	status := z.GetDnssecStatus()
	require.NoError(t, status.Error)
	assert.True(t, z.DnssecStatus.IsNull())
}

func TestIsTransferLocked(t *testing.T) {
	// Synthetic: domain.LockStatusEnum values (domain.json); no target showed this.
	assert.True(t, isTransferLocked("locked"))
	assert.False(t, isTransferLocked("locking"))
	assert.False(t, isTransferLocked("unlocking"))
	assert.False(t, isTransferLocked("unlocked"))
	assert.False(t, isTransferLocked("unavailable"))
}

func TestDomainDnsZoneReadsOnlyItsZone(t *testing.T) {
	// Synthetic: two hosted zones; resolving one domain's zone must not read
	// the other zone's detail. No target showed this.
	routes := domainRoutes()
	routes["/domain/zone"] = ok(`["example.com","other.net"]`)
	routes["/domain/zone/other.net"] = ok(`{"name":"other.net"}`)
	runtime, api := newTestRuntime(t, routes)
	domains := newRoot(t, runtime).GetDomains()
	require.NoError(t, domains.Error)
	for _, x := range domains.Data {
		require.NoError(t, x.(*mqlOvhcloudDomain).GetDnsZone().Error)
	}
	assert.Equal(t, 1, api.hitCount("/domain/zone"))
	assert.Equal(t, 1, api.hitCount("/domain/zone/example.com"))
	assert.Equal(t, 0, api.hitCount("/domain/zone/other.net"))

	// The root list reuses the cached names and the zone already read.
	zones := newRoot(t, runtime).GetDnsZones()
	require.NoError(t, zones.Error)
	require.Len(t, zones.Data, 2)
	assert.Equal(t, 1, api.hitCount("/domain/zone"))
}
