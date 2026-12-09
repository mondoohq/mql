// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	slbclient "github.com/alibabacloud-go/slb-20140515/v4/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: response shape from the ListTLSCipherPolicies API reference; no
// account with a custom CLB TLS policy was available to measure.
const slbTlsCipherPoliciesPage = `{
  "IsTruncated": false,
  "NextToken": "",
  "RequestId": "D3B8C3B4-0000-0000-0000-000000000000",
  "TotalCount": 2,
  "TLSCipherPolicies": [
    {
      "InstanceId": "tls-bp17elso1h323r0001",
      "Name": "TLSPolicy-pqc",
      "Status": "normal",
      "CreateTime": 1608273800000,
      "TLSVersions": ["TLSv1.2", "TLSv1.3"],
      "Ciphers": ["ECDHE-RSA-AES128-GCM-SHA256", "TLS_AES_128_GCM_SHA256"],
      "RelateListeners": [
        {"LoadBalancerId": "lb-bp1b6c719dfa08ex0001", "Port": 443, "Protocol": "HTTPS"},
        {"LoadBalancerId": "", "Port": 8443, "Protocol": "HTTPS"}
      ]
    },
    {
      "InstanceId": "tls-bp17elso1h323r0002",
      "Status": "configuring"
    }
  ]
}`

func TestSlbTlsCipherPolicyArgs(t *testing.T) {
	var body slbclient.ListTLSCipherPoliciesResponseBody
	require.NoError(t, json.Unmarshal([]byte(slbTlsCipherPoliciesPage), &body))
	require.Len(t, body.TLSCipherPolicies, 2)

	t.Run("full record", func(t *testing.T) {
		args, related := slbTlsCipherPolicyArgs("cn-hangzhou", body.TLSCipherPolicies[0])
		assert.Equal(t, "cn-hangzhou/tls-bp17elso1h323r0001", args["__id"].Value)
		assert.Equal(t, "tls-bp17elso1h323r0001", args["instanceId"].Value)
		assert.Equal(t, "TLSPolicy-pqc", args["name"].Value)
		assert.Equal(t, "normal", args["status"].Value)
		assert.Equal(t, []any{"TLSv1.2", "TLSv1.3"}, args["tlsVersions"].Value)
		assert.Equal(t, []any{"ECDHE-RSA-AES128-GCM-SHA256", "TLS_AES_128_GCM_SHA256"}, args["ciphers"].Value)
		created, ok := args["createTime"].Value.(*time.Time)
		require.True(t, ok)
		assert.Equal(t, time.Date(2020, 12, 18, 6, 43, 20, 0, time.UTC), *created)
		// the entry without a load balancer id is dropped; the protocol is
		// normalized to the lower case the listener listing reports
		assert.Equal(t, map[string]struct{}{"lb-bp1b6c719dfa08ex0001/https/443": {}}, related)
	})

	t.Run("absent optional values stay null or empty", func(t *testing.T) {
		args, related := slbTlsCipherPolicyArgs("cn-hangzhou", body.TLSCipherPolicies[1])
		assert.Nil(t, args["name"].Value)
		assert.Nil(t, args["createTime"].Value)
		assert.Equal(t, []any{}, args["tlsVersions"].Value)
		assert.Equal(t, []any{}, args["ciphers"].Value)
		assert.Empty(t, related)
	})
}

func TestSlbListenerKey(t *testing.T) {
	assert.Equal(t, slbListenerKey("lb-1", "https", 443), slbListenerKey("lb-1", "HTTPS", 443))
	assert.NotEqual(t, slbListenerKey("lb-1", "https", 443), slbListenerKey("lb-1", "https", 8443))
	assert.NotEqual(t, slbListenerKey("lb-1", "https", 443), slbListenerKey("lb-2", "https", 443))
}

func TestSlbTlsCipherPoliciesNextPage(t *testing.T) {
	page := func(token string, truncated *bool) *slbclient.ListTLSCipherPoliciesResponseBody {
		return &slbclient.ListTLSCipherPoliciesResponseBody{NextToken: new(token), IsTruncated: truncated}
	}

	next, more := slbTlsCipherPoliciesNextPage("", page("tok-2", new(true)))
	assert.True(t, more)
	assert.Equal(t, "tok-2", next)

	next, more = slbTlsCipherPoliciesNextPage("tok-1", page("tok-2", nil))
	assert.True(t, more)
	assert.Equal(t, "tok-2", next)

	_, more = slbTlsCipherPoliciesNextPage("tok-1", page("", nil))
	assert.False(t, more, "no token ends the walk")

	_, more = slbTlsCipherPoliciesNextPage("tok-1", page("tok-2", new(false)))
	assert.False(t, more, "a page reporting itself as the last ends the walk")

	_, more = slbTlsCipherPoliciesNextPage("tok-1", page("tok-1", new(true)))
	assert.False(t, more, "a repeated token must not loop")
}

func TestMatchesCustomTlsCipherPolicy(t *testing.T) {
	assert.True(t, matchesCustomTlsCipherPolicy("cn-hangzhou", "tls-1", "cn-hangzhou", "tls-1"))
	assert.True(t, matchesCustomTlsCipherPolicy("cn-hangzhou", "tls-1", "", "tls-1"))
	assert.False(t, matchesCustomTlsCipherPolicy("cn-beijing", "tls-1", "cn-hangzhou", "tls-1"))
	assert.False(t, matchesCustomTlsCipherPolicy("cn-hangzhou", "tls-1", "cn-hangzhou", "tls-2"))
	// a built-in policy name never matches a custom policy
	assert.False(t, matchesCustomTlsCipherPolicy("cn-hangzhou", "tls-1", "cn-hangzhou", "tls_cipher_policy_1_2"))
	assert.False(t, matchesCustomTlsCipherPolicy("cn-hangzhou", "", "cn-hangzhou", ""))
}
