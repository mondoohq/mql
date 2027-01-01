// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	nlbclient "github.com/alibabacloud-go/nlb-20220430/v4/client"
	tea "github.com/alibabacloud-go/tea/tea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/llx"
)

func nlbListenerCert(id, certType string, isDefault bool) *nlbclient.ListListenerCertificatesResponseBodyCertificates {
	c := &nlbclient.ListListenerCertificatesResponseBodyCertificates{
		CertificateId: tea.String(id),
		IsDefault:     tea.Bool(isDefault),
	}
	if certType != "" {
		c.CertificateType = tea.String(certType)
	}
	return c
}

// TestCollectNlbListenerCertificateIds covers the certificate walk behind
// alicloud.nlb.listener.certificateIds. ListListeners returns only the default
// certificate, so a TCPSSL listener serving more domains through additional
// certificates reported one ID.
func TestCollectNlbListenerCertificateIds(t *testing.T) {
	t.Run("default and additional certificates across pages", func(t *testing.T) {
		// Synthetic: response shape from the NLB ListListenerCertificates API
		// reference; no listener with additional certificates was available.
		pages := map[string]*nlbclient.ListListenerCertificatesResponseBody{
			"": {
				Certificates: []*nlbclient.ListListenerCertificatesResponseBodyCertificates{
					nlbListenerCert("1001-cn-hangzhou", "Server", true),
					nlbListenerCert("1002-cn-hangzhou", "Server", false),
				},
				NextToken: tea.String("page2"),
			},
			"page2": {
				Certificates: []*nlbclient.ListListenerCertificatesResponseBodyCertificates{
					nlbListenerCert("1003-cn-hangzhou", "Server", false),
				},
			},
		}
		asked := []string{}
		got, err := collectNlbListenerCertificateIds(func(token *string) (*nlbclient.ListListenerCertificatesResponseBody, error) {
			asked = append(asked, tea.StringValue(token))
			return pages[tea.StringValue(token)], nil
		})
		require.NoError(t, err)
		assert.Equal(t, []any{"1001-cn-hangzhou", "1002-cn-hangzhou", "1003-cn-hangzhou"}, got)
		assert.Equal(t, []string{"", "page2"}, asked)
	})

	t.Run("CA certificates, nil and blank entries are skipped", func(t *testing.T) {
		// Synthetic: an unfiltered answer mixing types; no target showed this.
		got, err := collectNlbListenerCertificateIds(func(token *string) (*nlbclient.ListListenerCertificatesResponseBody, error) {
			return &nlbclient.ListListenerCertificatesResponseBody{
				Certificates: []*nlbclient.ListListenerCertificatesResponseBodyCertificates{
					nil,
					nlbListenerCert("", "Server", false),
					nlbListenerCert("ca-1", "Ca", false),
					nlbListenerCert("2001", "", true),
				},
			}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, []any{"2001"}, got)
	})

	t.Run("a nil body ends the walk with what was read", func(t *testing.T) {
		// Synthetic: empty response; no target showed this.
		got, err := collectNlbListenerCertificateIds(func(token *string) (*nlbclient.ListListenerCertificatesResponseBody, error) {
			return nil, nil
		})
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("an error is returned, not an empty list", func(t *testing.T) {
		// Synthetic: refused call; no target showed this.
		got, err := collectNlbListenerCertificateIds(func(token *string) (*nlbclient.ListListenerCertificatesResponseBody, error) {
			return nil, errors.New("denied")
		})
		require.Error(t, err)
		assert.Nil(t, got)
	})
}

func TestNlbIsRefusal(t *testing.T) {
	// Synthetic: classified kinds as classifyAlicloudError produces them.
	base := errors.New("boom")
	assert.True(t, alicloudIsRefusal(llx.Forbidden(base)))
	assert.True(t, alicloudIsRefusal(llx.Unauthenticated(base)))
	assert.True(t, alicloudIsRefusal(llx.NotApplicable(base)))
	assert.False(t, alicloudIsRefusal(llx.Unavailable(base)))
	assert.False(t, alicloudIsRefusal(llx.TooManyRequests(base)))
	assert.False(t, alicloudIsRefusal(base))
}

// TestNlbZoneAddresses covers the zone and public address reader behind
// zoneIds and publicIpv4Addresses.
func TestNlbZoneAddresses(t *testing.T) {
	// Synthetic: zone mappings shaped like the ListLoadBalancers reference; no
	// target showed this.
	addr := func(public string) *nlbclient.ListLoadBalancersResponseBodyLoadBalancersZoneMappingsLoadBalancerAddresses {
		a := &nlbclient.ListLoadBalancersResponseBodyLoadBalancersZoneMappingsLoadBalancerAddresses{PrivateIPv4Address: tea.String("10.0.0.5")}
		if public != "" {
			a.PublicIPv4Address = tea.String(public)
		}
		return a
	}
	mappings := []*nlbclient.ListLoadBalancersResponseBodyLoadBalancersZoneMappings{
		{ZoneId: tea.String("cn-beijing-a"), LoadBalancerAddresses: []*nlbclient.ListLoadBalancersResponseBodyLoadBalancersZoneMappingsLoadBalancerAddresses{addr("198.51.100.7"), nil}},
		nil,
		{ZoneId: tea.String("cn-beijing-b"), LoadBalancerAddresses: []*nlbclient.ListLoadBalancersResponseBodyLoadBalancersZoneMappingsLoadBalancerAddresses{addr("")}},
	}
	zones, ips := nlbZoneAddresses(mappings)
	assert.Equal(t, []string{"cn-beijing-a", "cn-beijing-b"}, zones)
	assert.Equal(t, []string{"198.51.100.7"}, ips, "a zone with only a private address contributes no public one")

	zones, ips = nlbZoneAddresses(nil)
	assert.Empty(t, zones)
	assert.Empty(t, ips)
}
