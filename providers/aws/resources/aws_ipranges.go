// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"go.mondoo.com/mql/utils/iox"
)

// awsIpRangesURL is the list of address ranges AWS publishes for its services.
// https://docs.aws.amazon.com/vpc/latest/userguide/aws-ip-ranges.html
const awsIpRangesURL = "https://ip-ranges.amazonaws.com/ip-ranges.json"

var awsIpRangesHTTPClient = &http.Client{Timeout: 30 * time.Second}

type awsIpRangesDocument struct {
	Prefixes []struct {
		IpPrefix string `json:"ip_prefix"`
	} `json:"prefixes"`
	Ipv6Prefixes []struct {
		Ipv6Prefix string `json:"ipv6_prefix"`
	} `json:"ipv6_prefixes"`
}

var awsIpRanges struct {
	sync.Mutex
	prefixes []netip.Prefix
}

// publishedAwsIpRanges returns the published AWS address ranges. A successful
// download is kept for the lifetime of the process. A failed one is not, so a
// later call tries again and every caller sees the error until one succeeds.
func publishedAwsIpRanges(ctx context.Context) ([]netip.Prefix, error) {
	awsIpRanges.Lock()
	defer awsIpRanges.Unlock()
	if awsIpRanges.prefixes != nil {
		return awsIpRanges.prefixes, nil
	}
	prefixes, err := fetchAwsIpRanges(ctx, awsIpRangesHTTPClient, awsIpRangesURL)
	if err != nil {
		return nil, fmt.Errorf("cannot load the AWS address ranges from %s: %w", awsIpRangesURL, err)
	}
	awsIpRanges.prefixes = prefixes
	return prefixes, nil
}

func fetchAwsIpRanges(ctx context.Context, client *http.Client, endpoint string) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := iox.ReadAllLimit(resp.Body, 64<<20)
	if err != nil {
		return nil, err
	}
	var doc awsIpRangesDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	prefixes := make([]netip.Prefix, 0, len(doc.Prefixes)+len(doc.Ipv6Prefixes))
	for _, p := range doc.Prefixes {
		if prefix, err := netip.ParsePrefix(p.IpPrefix); err == nil {
			prefixes = append(prefixes, prefix.Masked())
		}
	}
	for _, p := range doc.Ipv6Prefixes {
		if prefix, err := netip.ParsePrefix(p.Ipv6Prefix); err == nil {
			prefixes = append(prefixes, prefix.Masked())
		}
	}
	// An empty list would make every address look like it is outside AWS.
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("the document lists no address ranges")
	}
	return prefixes, nil
}

// addressesInPrefixes returns the values that parse as an IP address and lie
// inside one of the prefixes, in their original order. Route 53 keeps an IPv6
// value as it was typed, and every other AWS API returns the compressed
// lower-case form, so the result uses that form and compares equal to them.
func addressesInPrefixes(values []string, prefixes []netip.Prefix) []string {
	res := []string{}
	for _, v := range values {
		addr, err := netip.ParseAddr(v)
		if err != nil {
			continue
		}
		addr = addr.Unmap()
		for _, p := range prefixes {
			if p.Contains(addr) {
				res = append(res, addr.String())
				break
			}
		}
	}
	return res
}
