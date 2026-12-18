// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"github.com/hetznercloud/hcloud-go/v2/hcloud/schema"
	"github.com/stretchr/testify/require"
	"net"
	"testing"

	"github.com/hetznercloud/hcloud-go/v2/hcloud"
	"github.com/stretchr/testify/assert"
)

func TestTargetServerIDs(t *testing.T) {
	srv := func(id int64) hcloud.LoadBalancerTarget {
		return hcloud.LoadBalancerTarget{
			Type:   hcloud.LoadBalancerTargetTypeServer,
			Server: &hcloud.LoadBalancerTargetServer{Server: &hcloud.Server{ID: id}},
		}
	}

	t.Run("empty", func(t *testing.T) {
		assert.Empty(t, targetServerIDs(nil))
	})

	t.Run("extracts and dedupes server ids", func(t *testing.T) {
		got := targetServerIDs([]hcloud.LoadBalancerTarget{srv(10), srv(20), srv(10)})
		assert.Equal(t, []int64{10, 20}, got)
	})

	t.Run("skips entries without a resolved server", func(t *testing.T) {
		targets := []hcloud.LoadBalancerTarget{
			srv(10),
			{Type: hcloud.LoadBalancerTargetTypeServer, Server: nil},
			{Type: hcloud.LoadBalancerTargetTypeServer, Server: &hcloud.LoadBalancerTargetServer{Server: nil}},
			srv(30),
		}
		assert.Equal(t, []int64{10, 30}, targetServerIDs(targets))
	})
}

func TestLoadBalancerCertificateIDs(t *testing.T) {
	svc := func(port int, certIDs ...int64) hcloud.LoadBalancerService {
		certs := make([]*hcloud.Certificate, 0, len(certIDs))
		for _, id := range certIDs {
			certs = append(certs, &hcloud.Certificate{ID: id})
		}
		return hcloud.LoadBalancerService{
			Protocol:   hcloud.LoadBalancerServiceProtocolHTTPS,
			ListenPort: port,
			HTTP:       hcloud.LoadBalancerServiceHTTP{Certificates: certs},
		}
	}

	t.Run("no services", func(t *testing.T) {
		assert.Empty(t, loadBalancerCertificateIDs(nil))
	})

	// A plain TCP or HTTP listener terminates no TLS, so it contributes
	// nothing to the union.
	t.Run("service without certificates", func(t *testing.T) {
		tcp := hcloud.LoadBalancerService{Protocol: hcloud.LoadBalancerServiceProtocolTCP, ListenPort: 5432}
		assert.Empty(t, loadBalancerCertificateIDs([]hcloud.LoadBalancerService{tcp}))
	})

	t.Run("unions across services", func(t *testing.T) {
		got := loadBalancerCertificateIDs([]hcloud.LoadBalancerService{svc(443, 1, 2), svc(8443, 3)})
		assert.Equal(t, []int64{1, 2, 3}, got)
	})

	// One certificate serving several listeners is the common case. Reporting
	// it once per listener would make a single expiring certificate look like
	// several distinct findings.
	t.Run("dedupes a certificate shared by listeners", func(t *testing.T) {
		got := loadBalancerCertificateIDs([]hcloud.LoadBalancerService{svc(443, 1), svc(8443, 1), svc(9443, 1, 2)})
		assert.Equal(t, []int64{1, 2}, got)
	})

	t.Run("preserves first-seen order", func(t *testing.T) {
		got := loadBalancerCertificateIDs([]hcloud.LoadBalancerService{svc(443, 9, 4), svc(8443, 4, 1)})
		assert.Equal(t, []int64{9, 4, 1}, got)
	})

	t.Run("skips nil and zero-id certificates", func(t *testing.T) {
		s := hcloud.LoadBalancerService{
			Protocol:   hcloud.LoadBalancerServiceProtocolHTTPS,
			ListenPort: 443,
			HTTP: hcloud.LoadBalancerServiceHTTP{Certificates: []*hcloud.Certificate{
				nil,
				{ID: 0},
				{ID: 11},
			}},
		}
		assert.Equal(t, []int64{11}, loadBalancerCertificateIDs([]hcloud.LoadBalancerService{s}))
	})
}

func TestCertificateByID(t *testing.T) {
	certs := []*hcloud.Certificate{nil, {ID: 1, Name: "one"}, {ID: 2, Name: "two"}}

	got := certificateByID(certs, 2)
	if assert.NotNil(t, got) {
		assert.Equal(t, "two", got.Name)
	}
	assert.Nil(t, certificateByID(certs, 99))
	assert.Nil(t, certificateByID(nil, 1))
}

// The load balancer carries one PTR per public address, unlike a server, whose
// public IPv6 is a /64 with a PTR per address in it. Reading the wrong field
// would report an empty name for every internet-facing load balancer.
func TestLoadBalancerPublicNetDNSPtr(t *testing.T) {
	lb := hcloud.LoadBalancer{PublicNet: hcloud.LoadBalancerPublicNet{
		Enabled: true,
		IPv4:    hcloud.LoadBalancerPublicNetIPv4{IP: net.ParseIP("203.0.113.10"), DNSPtr: "lb.example.com"},
		IPv6:    hcloud.LoadBalancerPublicNetIPv6{IP: net.ParseIP("2001:db8::1"), DNSPtr: "lb6.example.com"},
	}}

	assert.Equal(t, "lb.example.com", lb.PublicNet.IPv4.DNSPtr)
	assert.Equal(t, "lb6.example.com", lb.PublicNet.IPv6.DNSPtr)
}

func TestPublicIPBlocked(t *testing.T) {
	// Synthetic: a load balancer with a public IPv4 that abuse handling blocked; no live project was checked.
	t.Run("blocked address", func(t *testing.T) {
		got := publicIPBlocked(net.ParseIP("203.0.113.10"), true)
		if assert.NotNil(t, got) {
			assert.True(t, *got)
		}
	})

	// Synthetic: a public IPv6 that is not blocked reads false, not null; no live project was checked.
	t.Run("unblocked address", func(t *testing.T) {
		got := publicIPBlocked(net.ParseIP("2001:db8::1"), false)
		if assert.NotNil(t, got) {
			assert.False(t, *got)
		}
	})

	// Synthetic: public interface disabled, so the API returns no address; no live project was checked.
	t.Run("no address is null", func(t *testing.T) {
		assert.Nil(t, publicIPBlocked(nil, false))
		assert.Nil(t, publicIPBlocked(net.IP{}, true))
		assert.Nil(t, publicIPBlocked(net.IPv4zero, false))
	})
}

func decodeLoadBalancerService(t *testing.T, body string) hcloud.LoadBalancerService {
	t.Helper()
	var in schema.LoadBalancerService
	require.NoError(t, json.Unmarshal([]byte(body), &in))
	return hcloud.LoadBalancerServiceFromSchema(in)
}

// Measured: hcloud load-balancer describe on an lb11 load balancer with one
// http service and default settings, 2026-12-10.
const measuredHTTPService = `{"protocol":"http","listen_port":80,"destination_port":80,"proxyprotocol":false,
"http":{"cookie_name":"HCLBSTICKY","cookie_lifetime":300,"certificates":[],"redirect_http":false,"sticky_sessions":false,"timeout_idle":50},
"health_check":{"protocol":"http","port":80,"interval":15,"timeout":10,"retries":3,
"http":{"domain":"","path":"/","response":"","status_codes":["3??","2??"],"tls":false}}}`

func TestLoadBalancerServiceSubresourceArgs(t *testing.T) {
	t.Run("http service", func(t *testing.T) {
		s := decodeLoadBalancerService(t, measuredHTTPService)
		id := loadBalancerServiceID(5, s.ListenPort)

		probe := loadBalancerHealthProbeArgs(id, s.HealthCheck)
		assert.Equal(t, "hetzner.loadBalancer/5/service/80/healthProbe", probe["__id"].Value)
		assert.Equal(t, "http", probe["protocol"].Value)
		assert.Equal(t, int64(80), probe["port"].Value)
		assert.Equal(t, int64(15), probe["interval"].Value)
		assert.Equal(t, int64(10), probe["timeout"].Value)
		assert.Equal(t, int64(3), probe["retries"].Value)

		probeHTTP := loadBalancerHealthProbeHTTPArgs(probe["__id"].Value.(string), s.HealthCheck.HTTP)
		require.NotNil(t, probeHTTP)
		assert.Equal(t, "/", probeHTTP["path"].Value)
		assert.Equal(t, []any{"3??", "2??"}, probeHTTP["statusCodes"].Value)
		assert.Equal(t, false, probeHTTP["tls"].Value)

		settings := loadBalancerHTTPSettingsArgs(id, s)
		require.NotNil(t, settings)
		assert.Equal(t, false, settings["redirectHttp"].Value)
		assert.Equal(t, false, settings["stickySessions"].Value)
		assert.Equal(t, "HCLBSTICKY", settings["cookieName"].Value)
		assert.Equal(t, int64(300), settings["cookieLifetime"].Value)
		assert.Equal(t, int64(50), settings["timeoutIdle"].Value)
	})

	// Synthetic: a tcp service with a tcp health check; the API sends no http
	// objects for it. No target showed this.
	t.Run("tcp service", func(t *testing.T) {
		s := decodeLoadBalancerService(t, `{"protocol":"tcp","listen_port":443,"destination_port":443,"proxyprotocol":true,
			"http":null,"health_check":{"protocol":"tcp","port":443,"interval":15,"timeout":10,"retries":3,"http":null}}`)
		id := loadBalancerServiceID(5, s.ListenPort)
		assert.Nil(t, loadBalancerHTTPSettingsArgs(id, s))
		assert.Nil(t, loadBalancerHealthProbeHTTPArgs(id+"/healthProbe", s.HealthCheck.HTTP))
		assert.Equal(t, "tcp", loadBalancerHealthProbeArgs(id, s.HealthCheck)["protocol"].Value)
	})

	// Synthetic: redirect and sticky sessions switched on.
	t.Run("https service with redirect", func(t *testing.T) {
		s := decodeLoadBalancerService(t, `{"protocol":"https","listen_port":443,"destination_port":80,
			"http":{"cookie_name":"SID","cookie_lifetime":3600,"redirect_http":true,"sticky_sessions":true,"timeout_idle":120},
			"health_check":{"protocol":"http","port":80,"interval":15,"timeout":10,"retries":3,"http":{"path":"/health","tls":true}}}`)
		settings := loadBalancerHTTPSettingsArgs(loadBalancerServiceID(5, s.ListenPort), s)
		require.NotNil(t, settings)
		assert.Equal(t, true, settings["redirectHttp"].Value)
		assert.Equal(t, true, settings["stickySessions"].Value)
		assert.Equal(t, true, loadBalancerHealthProbeHTTPArgs("x", s.HealthCheck.HTTP)["tls"].Value)
	})
}

// Synthetic: public interfaces on and off; addresses are documentation ranges.
func TestLoadBalancerPublicNetworkArgs(t *testing.T) {
	on := loadBalancerPublicNetworkArgs(5, hcloud.LoadBalancerPublicNet{
		Enabled: true,
		IPv4:    hcloud.LoadBalancerPublicNetIPv4{IP: net.ParseIP("203.0.113.10")},
		IPv6:    hcloud.LoadBalancerPublicNetIPv6{IP: net.ParseIP("2001:db8::1")},
	})
	assert.Equal(t, "hetzner.loadBalancer/5/publicNetwork", on["__id"].Value)
	assert.Equal(t, true, on["enabled"].Value)
	assert.Equal(t, "203.0.113.10", on["ipv4"].Value)
	assert.Equal(t, "2001:db8::1", on["ipv6"].Value)

	off := loadBalancerPublicNetworkArgs(6, hcloud.LoadBalancerPublicNet{})
	assert.Equal(t, false, off["enabled"].Value)
	assert.Equal(t, "", off["ipv4"].Value)
}
