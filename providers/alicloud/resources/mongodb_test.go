// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	ddsclient "github.com/alibabacloud-go/dds-20151201/v10/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMongodbAccountID(t *testing.T) {
	// Synthetic: a sharded cluster reports root once per account type; no target showed this.
	cs := mongodbAccountID("dds-1", "cs", "admin", "root")
	db := mongodbAccountID("dds-1", "db", "admin", "root")
	assert.NotEqual(t, cs, db)

	// Synthetic: one user name in two authentication databases.
	assert.NotEqual(t,
		mongodbAccountID("dds-1", "normal", "admin", "app"),
		mongodbAccountID("dds-1", "normal", "orders", "app"))

	// Synthetic: the same account on two instances.
	assert.NotEqual(t,
		mongodbAccountID("dds-1", "normal", "admin", "root"),
		mongodbAccountID("dds-2", "normal", "admin", "root"))
}

func TestMongodbRoleID(t *testing.T) {
	// Synthetic: read on admin and read on a user database are different roles.
	assert.NotEqual(t, mongodbRoleID("dds-1", "admin", "read"), mongodbRoleID("dds-1", "orders", "read"))
	assert.NotEqual(t, mongodbRoleID("dds-1", "admin", "read"), mongodbRoleID("dds-2", "admin", "read"))
	assert.Equal(t, "dds-1/role/admin/readWrite", mongodbRoleID("dds-1", "admin", "readWrite"))
}

// TestMongodbReplicaSetPublicAddresses covers the replica set and standalone
// reader behind publicConnectionStrings.
func TestMongodbReplicaSetPublicAddresses(t *testing.T) {
	_, ok := mongodbReplicaSetPublicAddresses(nil)
	assert.False(t, ok, "no response is unknown, not closed")
	_, ok = mongodbReplicaSetPublicAddresses(&ddsclient.DescribeReplicaSetRoleResponseBody{})
	assert.False(t, ok, "no node list is unknown, not closed")

	// Synthetic: network types (VPC, Classic, Public) as the DescribeReplicaSetRole
	// reference lists them; no target showed this.
	raw := `{"ReplicaSets":{"ReplicaSet":[
		{"ConnectionDomain":"dds-x1.mongodb.rds.aliyuncs.com","NetworkType":"VPC","ReplicaSetRole":"Primary"},
		{"ConnectionDomain":"dds-x1-pub.mongodb.rds.aliyuncs.com","NetworkType":"Public","ReplicaSetRole":"Primary"},
		{"ConnectionDomain":"dds-x2-pub.mongodb.rds.aliyuncs.com","NetworkType":"Public","ReplicaSetRole":"Secondary"},
		{"ConnectionDomain":"dds-x2-pub.mongodb.rds.aliyuncs.com","NetworkType":"Public","ReplicaSetRole":"Secondary"}]}}`
	var body ddsclient.DescribeReplicaSetRoleResponseBody
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	addrs, ok := mongodbReplicaSetPublicAddresses(&body)
	require.True(t, ok)
	assert.Equal(t, []string{"dds-x1-pub.mongodb.rds.aliyuncs.com", "dds-x2-pub.mongodb.rds.aliyuncs.com"}, addrs)

	addrs, ok = mongodbReplicaSetPublicAddresses(&ddsclient.DescribeReplicaSetRoleResponseBody{
		ReplicaSets: &ddsclient.DescribeReplicaSetRoleResponseBodyReplicaSets{},
	})
	require.True(t, ok)
	assert.Empty(t, addrs, "an instance with only private endpoints has none")
}

// TestMongodbShardingPublicAddresses covers the sharded cluster reader behind
// publicConnectionStrings.
func TestMongodbShardingPublicAddresses(t *testing.T) {
	_, ok := mongodbShardingPublicAddresses(&ddsclient.DescribeShardingNetworkAddressResponseBody{})
	assert.False(t, ok, "neither list is unknown, not closed")

	// Synthetic: shape from the DescribeShardingNetworkAddress reference; no
	// target showed this.
	raw := `{"NetworkAddresses":{"NetworkAddress":[
		{"NetworkAddress":"s-x1.mongodb.rds.aliyuncs.com","NetworkType":"VPC","NodeType":"mongos"},
		{"NetworkAddress":"s-x1-pub.mongodb.rds.aliyuncs.com","NetworkType":"Public","NodeType":"mongos"}]},
		"CompatibleConnections":{"CompatibleConnection":[
		{"NetworkAddress":"s-x1-pub.mongodb.rds.aliyuncs.com","NetworkType":"Public"},
		{"NetworkAddress":"s-x2-pub.mongodb.rds.aliyuncs.com","NetworkType":"Public"}]}}`
	var body ddsclient.DescribeShardingNetworkAddressResponseBody
	require.NoError(t, json.Unmarshal([]byte(raw), &body))
	addrs, ok := mongodbShardingPublicAddresses(&body)
	require.True(t, ok)
	assert.Equal(t, []string{"s-x1-pub.mongodb.rds.aliyuncs.com", "s-x2-pub.mongodb.rds.aliyuncs.com"}, addrs)
}
