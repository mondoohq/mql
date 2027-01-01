// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	albclient "github.com/alibabacloud-go/alb-20200616/v2/client"
	tea "github.com/alibabacloud-go/tea/tea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func albListenerCert(id, certType string, isDefault bool) *albclient.ListListenerCertificatesResponseBodyCertificates {
	c := &albclient.ListListenerCertificatesResponseBodyCertificates{
		CertificateId: tea.String(id),
		IsDefault:     tea.Bool(isDefault),
	}
	if certType != "" {
		c.CertificateType = tea.String(certType)
	}
	return c
}

// TestCollectAlbListenerCertificateIds covers the certificate walk behind
// alicloud.alb.listener.certificateIds. GetListenerAttribute returns only the
// default certificate, so a listener serving more domains through additional
// certificates reported one ID.
func TestCollectAlbListenerCertificateIds(t *testing.T) {
	t.Run("default and additional certificates across pages", func(t *testing.T) {
		// Synthetic: response shape from the ListListenerCertificates API
		// reference; no listener with additional certificates was available.
		pages := map[string]*albclient.ListListenerCertificatesResponseBody{
			"": {
				Certificates: []*albclient.ListListenerCertificatesResponseBodyCertificates{
					albListenerCert("1001-cn-hangzhou", "Server", true),
					albListenerCert("1002-cn-hangzhou", "Server", false),
				},
				NextToken: tea.String("page2"),
			},
			"page2": {
				Certificates: []*albclient.ListListenerCertificatesResponseBodyCertificates{
					albListenerCert("1003-cn-hangzhou", "Server", false),
				},
			},
		}
		asked := []string{}
		got, err := collectAlbListenerCertificateIds(func(token *string) (*albclient.ListListenerCertificatesResponseBody, error) {
			asked = append(asked, tea.StringValue(token))
			return pages[tea.StringValue(token)], nil
		})
		require.NoError(t, err)
		assert.Equal(t, []any{"1001-cn-hangzhou", "1002-cn-hangzhou", "1003-cn-hangzhou"}, got)
		assert.Equal(t, []string{"", "page2"}, asked)
	})

	t.Run("CA certificates, nil and blank entries are skipped", func(t *testing.T) {
		// Synthetic: an unfiltered answer mixing types; no target showed this.
		got, err := collectAlbListenerCertificateIds(func(token *string) (*albclient.ListListenerCertificatesResponseBody, error) {
			return &albclient.ListListenerCertificatesResponseBody{
				Certificates: []*albclient.ListListenerCertificatesResponseBodyCertificates{
					nil,
					albListenerCert("", "Server", false),
					albListenerCert("ca-1", "Ca", false),
					albListenerCert("2001", "", true),
				},
			}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, []any{"2001"}, got)
	})

	t.Run("a repeated token stops the walk", func(t *testing.T) {
		// Synthetic: stuck cursor guard; no target showed this.
		calls := 0
		got, err := collectAlbListenerCertificateIds(func(token *string) (*albclient.ListListenerCertificatesResponseBody, error) {
			calls++
			if calls > 2 {
				t.Fatal("stuck cursor was followed")
			}
			return &albclient.ListListenerCertificatesResponseBody{
				Certificates: []*albclient.ListListenerCertificatesResponseBodyCertificates{
					albListenerCert("3001", "Server", true),
				},
				NextToken: tea.String("same"),
			}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, []any{"3001", "3001"}, got)
	})

	t.Run("an error is returned, not an empty list", func(t *testing.T) {
		// Synthetic: refused call; no target showed this.
		got, err := collectAlbListenerCertificateIds(func(token *string) (*albclient.ListListenerCertificatesResponseBody, error) {
			return nil, errors.New("denied")
		})
		require.Error(t, err)
		assert.Nil(t, got)
	})
}

func TestAlbListenerPresentsCertificates(t *testing.T) {
	// Synthetic: protocol values from the ALB ListListeners API reference.
	assert.True(t, albListenerPresentsCertificates("HTTPS"))
	assert.True(t, albListenerPresentsCertificates("QUIC"))
	assert.False(t, albListenerPresentsCertificates("HTTP"))
	assert.False(t, albListenerPresentsCertificates(""))
}

// TestAlbZoneAddresses covers the zone and public address reader behind
// zoneIds and publicIpv4Addresses.
func TestAlbZoneAddresses(t *testing.T) {
	// Synthetic: zone mappings shaped like the GetLoadBalancerAttribute
	// reference; no target showed this.
	zm := func(zone string, addrs ...string) *albclient.GetLoadBalancerAttributeResponseBodyZoneMappings {
		m := &albclient.GetLoadBalancerAttributeResponseBodyZoneMappings{ZoneId: tea.String(zone)}
		for _, a := range addrs {
			m.LoadBalancerAddresses = append(m.LoadBalancerAddresses, &albclient.GetLoadBalancerAttributeResponseBodyZoneMappingsLoadBalancerAddresses{
				Address: tea.String(a), IntranetAddress: tea.String("192.168.0.10"),
			})
		}
		return m
	}
	mappings := []*albclient.GetLoadBalancerAttributeResponseBodyZoneMappings{
		zm("cn-hangzhou-h", "203.0.113.10"), nil, zm("cn-hangzhou-i", "203.0.113.11"), zm("cn-hangzhou-i"),
	}

	zones, ips := albZoneAddresses("Internet", mappings)
	assert.Equal(t, []string{"cn-hangzhou-h", "cn-hangzhou-i"}, zones)
	assert.Equal(t, []string{"203.0.113.10", "203.0.113.11"}, ips)

	zones, ips = albZoneAddresses("Intranet", mappings)
	assert.Equal(t, []string{"cn-hangzhou-h", "cn-hangzhou-i"}, zones)
	assert.Empty(t, ips, "an internal ALB's Address is private and is not reported as public")

	zones, ips = albZoneAddresses("Internet", nil)
	assert.Empty(t, zones)
	assert.Empty(t, ips)
}

func TestAlbConnectionSettings(t *testing.T) {
	// Synthetic: a setting, a missing key and a nil entry; no target showed this.
	got := albConnectionSettings([]*albclient.ListServerGroupsResponseBodyServerGroupsConnectionSettings{
		nil,
		{Key: new("RequestTimeout"), Value: new("600")},
		{Value: new("orphan")},
	})
	assert.Equal(t, map[string]any{"RequestTimeout": "600"}, got)
	assert.Equal(t, map[string]any{}, albConnectionSettings(nil))
}
