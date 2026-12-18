// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	rkvclient "github.com/alibabacloud-go/r-kvstore-20150101/v8/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedisAiGatewayTags(t *testing.T) {
	// Synthetic: no target showed an untagged gateway.
	assert.Empty(t, redisAiGatewayTags(nil))

	// Synthetic: a nil entry and an entry without a key are dropped; a nil value reads as empty.
	got := redisAiGatewayTags(&rkvclient.DescribeTairAIGatewayInstancesResponseBodyInstancesTairSemanticCacheInstancesTags{
		Tag: []*rkvclient.DescribeTairAIGatewayInstancesResponseBodyInstancesTairSemanticCacheInstancesTagsTag{
			nil,
			{Value: new("orphan")},
			{Key: new("env"), Value: new("prod")},
			{Key: new("owner")},
		},
	})
	assert.Equal(t, map[string]any{"env": "prod", "owner": ""}, got)
}

func TestAddRedisAiGatewayParameter(t *testing.T) {
	// Synthetic: parameter rows as DescribeTairAIGatewayParameters returns them; no target showed these.
	res := map[string]any{}
	addRedisAiGatewayParameter(res, new("ai_cache"), new("on"))
	addRedisAiGatewayParameter(res, nil, new("dropped"))
	addRedisAiGatewayParameter(res, new(""), new("dropped"))
	addRedisAiGatewayParameter(res, new("ttl"), nil)
	assert.Equal(t, map[string]any{"ai_cache": "on", "ttl": ""}, res)
}

// TestRedisSSLDecode decodes DescribeInstanceSSL through the SDK's JSON tags
// and reads the certificate expiry the way sslExpireTime does. The API names
// the field SSLExpiredTime, unlike the SSLExpireTime of RDS.
func TestRedisSSLDecode(t *testing.T) {
	// Synthetic: shape from the DescribeInstanceSSL API reference; no live
	// instance was available.
	var body rkvclient.DescribeInstanceSSLResponseBody
	require.NoError(t, json.Unmarshal([]byte(`{"InstanceId":"r-bp1zxszhcgatnx****",
		"SSLEnabled":"Enable","SSLExpiredTime":"2020-08-05T09:05:53Z",
		"CertCommonName":"r-bp1zxszhcgatnx****.redis.rds.aliyuncs.com"}`), &body))
	got := redisParseTime(body.SSLExpiredTime)
	require.NotNil(t, got)
	assert.True(t, time.Date(2020, 8, 5, 9, 5, 53, 0, time.UTC).Equal(*got))

	// Synthetic: TLS never configured, so no expiry is reported.
	var off rkvclient.DescribeInstanceSSLResponseBody
	require.NoError(t, json.Unmarshal([]byte(`{"SSLEnabled":"Disable"}`), &off))
	assert.Nil(t, redisParseTime(off.SSLExpiredTime))
	assert.Nil(t, redisParseTime(new("")))
	assert.Nil(t, redisParseTime(new("2020-08-05 09:05:53")))
}

// TestRedisPublicConnectionStrings covers the filter behind
// publicConnectionStrings and publicNetworkAccess, decoding a response so a
// mistyped field tag fails too.
func TestRedisPublicConnectionStrings(t *testing.T) {
	// Synthetic: IP types (Public, Inner, Private) as the DescribeDBInstanceNetInfo
	// reference lists them; no target showed this.
	raw := `{"NetInfoItems":{"InstanceNetInfo":[
		{"ConnectionString":"r-x.redis.rds.aliyuncs.com","IPType":"Private","DBInstanceNetType":"2"},
		{"ConnectionString":"r-x-pub.redis.rds.aliyuncs.com","IPType":"Public","DBInstanceNetType":"0"},
		{"ConnectionString":"r-x-cls.redis.rds.aliyuncs.com","IPType":"Inner","DBInstanceNetType":"1"}]}}`
	var body rkvclient.DescribeDBInstanceNetInfoResponseBody
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	require.NotNil(t, body.NetInfoItems)
	assert.Equal(t, []string{"r-x-pub.redis.rds.aliyuncs.com"}, redisPublicConnectionStrings(body.NetInfoItems.InstanceNetInfo))

	assert.Empty(t, redisPublicConnectionStrings(nil))
	assert.Empty(t, redisPublicConnectionStrings([]*rkvclient.DescribeDBInstanceNetInfoResponseBodyNetInfoItemsInstanceNetInfo{nil, {}}))
}
