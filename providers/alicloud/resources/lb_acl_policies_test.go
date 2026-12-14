// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	albclient "github.com/alibabacloud-go/alb-20200616/v2/client"
	nlbclient "github.com/alibabacloud-go/nlb-20220430/v4/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTlsAllowsLegacy(t *testing.T) {
	tests := []struct {
		name     string
		versions []string
		expected bool
	}{
		{"modern only", []string{"TLSv1.2", "TLSv1.3"}, false},
		{"tls 1.0 admitted", []string{"TLSv1.0", "TLSv1.2"}, true},
		{"tls 1.1 admitted", []string{"TLSv1.1"}, true},
		// the API spells the oldest version both ways
		{"bare TLSv1 spelling", []string{"TLSv1"}, true},
		{"case insensitive", []string{"tlsv1.1"}, true},
		{"whitespace tolerated", []string{" TLSv1.0 "}, true},
		// a policy whose versions could not be read must not be reported as
		// admitting legacy TLS
		{"empty", nil, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, tlsAllowsLegacy(test.versions))
		})
	}
}

func TestSplitCommaList(t *testing.T) {
	tests := []struct {
		name     string
		raw      *string
		expected []string
	}{
		{"single", new("TLSv1.2"), []string{"TLSv1.2"}},
		{"multiple", new("TLSv1.2,TLSv1.3"), []string{"TLSv1.2", "TLSv1.3"}},
		{"whitespace tolerated", new(" TLSv1.2 , TLSv1.3 "), []string{"TLSv1.2", "TLSv1.3"}},
		{"trailing separator", new("TLSv1.2,"), []string{"TLSv1.2"}},
		// nil rather than a list holding "": an empty value is no versions,
		// not one blank version
		{"empty", new(""), nil},
		{"absent", nil, nil},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, splitCommaList(test.raw))
		})
	}
}

func TestAclCoversAllAddresses(t *testing.T) {
	tests := []struct {
		name     string
		entries  []any
		expected bool
	}{
		{"restrictive list", []any{"10.0.0.0/8", "192.0.2.0/24"}, false},
		// an allowlist holding the default route restricts nothing, while the
		// listener still reports access control as enabled
		{"ipv4 default route", []any{"10.0.0.0/8", "0.0.0.0/0"}, true},
		{"ipv6 default route", []any{"::/0"}, true},
		{"whitespace tolerated", []any{" 0.0.0.0/0 "}, true},
		// a single host, not the whole internet
		{"host address", []any{"0.0.0.0/32"}, false},
		{"empty list", []any{}, false},
		{"non-string entries ignored", []any{42, nil}, false},
		// Synthetic: halves that together hold every IPv4 address; the old
		// check matched only the literal default routes.
		{"ipv4 halves", []any{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{"non-canonical default route", []any{"10.1.2.3/0"}, true},
		// one half admits much of the internet but not every address
		{"one ipv4 half", []any{"0.0.0.0/1"}, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, aclCoversAllAddresses(test.entries))
		})
	}
}

func TestAlbSystemPolicyArgs(t *testing.T) {
	// Synthetic: response body shaped after the ListSystemSecurityPolicies API
	// reference (repeated TLSVersions and Ciphers); no live account was queried.
	raw := `{"RequestId":"r","SecurityPolicies":[{
		"SecurityPolicyId":"tls_cipher_policy_1_0",
		"TLSVersions":["TLSv1.0","TLSv1.1","TLSv1.2"],
		"Ciphers":["ECDHE-ECDSA-AES128-GCM-SHA256","AES128-SHA",""]}]}`
	var body albclient.ListSystemSecurityPoliciesResponseBody
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	require.Len(t, body.SecurityPolicies, 1)

	args := albSystemPolicyArgs("cn-hangzhou", body.SecurityPolicies[0])
	assert.Equal(t, "cn-hangzhou/tls_cipher_policy_1_0", args["__id"].Value)
	assert.Equal(t, "tls_cipher_policy_1_0", args["securityPolicyId"].Value)
	assert.Equal(t, true, args["builtIn"].Value)
	assert.Equal(t, []any{"TLSv1.0", "TLSv1.1", "TLSv1.2"}, args["tlsVersions"].Value)
	// blank cipher entries are dropped
	assert.Equal(t, []any{"ECDHE-ECDSA-AES128-GCM-SHA256", "AES128-SHA"}, args["ciphers"].Value)
	assert.Equal(t, true, args["allowsLegacyTls"].Value)
	// the API returns no name, status or resource group for built-in policies
	assert.Nil(t, args["securityPolicyName"].Value)
	assert.Nil(t, args["status"].Value)
	assert.Nil(t, args["resourceGroupId"].Value)
}

func TestNlbSystemPolicyArgs(t *testing.T) {
	// Synthetic: response body shaped after the ListSystemSecurityPolicy API
	// reference (comma-separated TlsVersion and Ciphers); no live account was
	// queried.
	raw := `{"RequestId":"r","SecurityPolicies":[{
		"SecurityPolicyId":"tls_cipher_policy_1_2_strict_with_1_3",
		"SecurityPolicyName":"tls_cipher_policy_1_2_strict_with_1_3",
		"TlsVersion":"TLSv1.2,TLSv1.3",
		"Ciphers":"TLS_AES_128_GCM_SHA256,ECDHE-RSA-AES256-GCM-SHA384"}]}`
	var body nlbclient.ListSystemSecurityPolicyResponseBody
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	require.Len(t, body.SecurityPolicies, 1)

	args := nlbSystemPolicyArgs("eu-central-1", body.SecurityPolicies[0])
	assert.Equal(t, "eu-central-1/tls_cipher_policy_1_2_strict_with_1_3", args["__id"].Value)
	assert.Equal(t, "tls_cipher_policy_1_2_strict_with_1_3", args["securityPolicyName"].Value)
	assert.Equal(t, true, args["builtIn"].Value)
	assert.Equal(t, []any{"TLSv1.2", "TLSv1.3"}, args["tlsVersions"].Value)
	assert.Equal(t, []any{"TLS_AES_128_GCM_SHA256", "ECDHE-RSA-AES256-GCM-SHA384"}, args["ciphers"].Value)
	assert.Equal(t, false, args["allowsLegacyTls"].Value)
	assert.Nil(t, args["status"].Value)
	assert.Nil(t, args["resourceGroupId"].Value)
}

func TestMatchesSystemPolicy(t *testing.T) {
	// Synthetic: built-in ids repeat in every region.
	tests := []struct {
		name                                           string
		policyRegion, policyID, listenerRegion, wanted string
		expected                                       bool
	}{
		{"same region and id", "cn-hangzhou", "tls_cipher_policy_1_0", "cn-hangzhou", "tls_cipher_policy_1_0", true},
		{"same id, other region", "cn-beijing", "tls_cipher_policy_1_0", "cn-hangzhou", "tls_cipher_policy_1_0", false},
		{"other id", "cn-hangzhou", "tls_cipher_policy_1_1", "cn-hangzhou", "tls_cipher_policy_1_0", false},
		{"listener names no policy", "cn-hangzhou", "", "cn-hangzhou", "", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, matchesSystemPolicy(test.policyRegion, test.policyID, test.listenerRegion, test.wanted))
		})
	}
}
