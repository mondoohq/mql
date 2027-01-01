// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: three entries in the shape of ip-ranges.amazonaws.com/ip-ranges.json
// and one prefix that does not parse. 52.47.0.0/16 is the range the live check
// of 2026-12-25 matched: a record to 52.47.0.10 was returned by awsAddresses.
const awsIpRangesSample = `{
  "syncToken": "1",
  "prefixes": [
    {"ip_prefix": "52.47.0.0/16", "region": "eu-west-3", "service": "EC2"},
    {"ip_prefix": "3.5.140.0/22", "region": "ap-northeast-2", "service": "AMAZON"},
    {"ip_prefix": "not-a-prefix", "region": "x", "service": "x"}
  ],
  "ipv6_prefixes": [
    {"ipv6_prefix": "2a05:d000::/25", "region": "eu-west-3", "service": "EC2"}
  ]
}`

func TestFetchAwsIpRanges(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(awsIpRangesSample))
	}))
	defer srv.Close()

	prefixes, err := fetchAwsIpRanges(context.Background(), srv.Client(), srv.URL)
	require.NoError(t, err)
	assert.Equal(t, []netip.Prefix{
		netip.MustParsePrefix("52.47.0.0/16"),
		netip.MustParsePrefix("3.5.140.0/22"),
		netip.MustParsePrefix("2a05:d000::/25"),
	}, prefixes)
}

func TestFetchAwsIpRangesErrors(t *testing.T) {
	// Synthetic: answers the endpoint never gave; no target showed this.
	t.Run("http status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer srv.Close()
		_, err := fetchAwsIpRanges(context.Background(), srv.Client(), srv.URL)
		require.Error(t, err)
	})
	t.Run("no ranges", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"prefixes": []}`))
		}))
		defer srv.Close()
		_, err := fetchAwsIpRanges(context.Background(), srv.Client(), srv.URL)
		require.Error(t, err)
	})
	t.Run("not json", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`<html>`))
		}))
		defer srv.Close()
		_, err := fetchAwsIpRanges(context.Background(), srv.Client(), srv.URL)
		require.Error(t, err)
	})
}

func TestAddressesInPrefixes(t *testing.T) {
	// Measured: an AWS account, 2026-12-25. A records to an address inside
	// 52.47.0.0/16, to 8.8.8.8 and to a 10.0.0.0/8 address: awsAddresses
	// returned only the first.
	// Measured: an AWS account, 2026-12-28. An AAAA record in expanded
	// upper-case spelling comes back from Route 53 as it was typed, while EC2
	// returns the same address compressed and in lower case.
	// Synthetic: the other IPv6 values, the neighbouring /16, the host name and
	// the empty value.
	prefixes := []netip.Prefix{
		netip.MustParsePrefix("52.47.0.0/16"),
		netip.MustParsePrefix("2a05:d000::/25"),
	}
	got := addressesInPrefixes([]string{
		"52.47.1.1",    // inside
		"52.48.0.1",    // next /16
		"10.0.0.1",     // private
		"8.8.8.8",      // public, not AWS
		"2a05:d012::1", // inside the IPv6 prefix
		"2A05:D012:0B1B:8200:24B0:70AD:FD01:E4AE",
		"2001:db8::1",     // outside
		"www.example.com", // not an address
		"",
	}, prefixes)
	assert.Equal(t, []string{"52.47.1.1", "2a05:d012::1", "2a05:d012:b1b:8200:24b0:70ad:fd01:e4ae"}, got)
	assert.Empty(t, addressesInPrefixes(nil, prefixes))
	assert.Empty(t, addressesInPrefixes([]string{"52.47.1.1"}, nil))
}
