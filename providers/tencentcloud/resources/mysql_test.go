// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cdb "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cdb/v20170320"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
)

func TestFetchMysql(t *testing.T) {
	// Synthetic: shapes from the SDK models cdb/v20170320.InstanceInfo,
	// DescribeBackupConfigResponseParams, DescribeSSLStatusResponseParams,
	// DescribeDBInstanceInfoResponseParams and SecurityGroup
	// (tencentcloud-sdk-go v1.3.234): a primary instance with an internet
	// address, 7 days of backups, SSL off, and encryption on.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		switch action {
		case "DescribeDBInstances":
			return `{"TotalCount":1,"Items":[{"InstanceId":"cdb-example1","InstanceName":"orders","Zone":"ap-guangzhou-3","EngineVersion":"8.0",
				"InstanceType":1,"Status":1,"Cpu":2,"Memory":4000,"Volume":100,"WanStatus":1,"WanDomain":"cdb-example1.sql.tencentcdb.com",
				"WanPort":25000,"Vip":"10.0.0.8","Vport":3306,"UniqVpcId":"vpc-example1","UniqSubnetId":"subnet-example1",
				"CreateTime":"2024-01-01 00:00:00","TagList":[{"TagKey":"env","TagValue":"prod"}]}],"RequestId":"r"}`
		case "DescribeBackupConfig":
			return `{"BackupExpireDays":7,"BinlogExpireDays":7,"BackupMethod":"physical","RequestId":"r"}`
		case "DescribeSSLStatus":
			return `{"Status":"OFF","Url":"https://example.invalid/ca.zip","RequestId":"r"}`
		case "DescribeDBInstanceInfo":
			return `{"InstanceId":"cdb-example1","Encryption":"YES","KeyId":"kms-db","KeyRegion":"ap-guangzhou","RequestId":"r"}`
		case "DescribeDBSecurityGroups":
			return `{"Groups":[{"SecurityGroupId":"sg-db","SecurityGroupName":"db"}],"RequestId":"r"}`
		}
		t.Fatalf("unexpected action %s", action)
		return ""
	})
	c, err := cdb.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)

	instances, err := fetchMysqlInstances(c)
	require.NoError(t, err)
	require.Len(t, instances, 1)
	args := mysqlInstanceArgs("ap-guangzhou", instances[0])
	assert.Equal(t, "running", args["status"].Value)
	assert.Equal(t, "primary", args["instanceType"].Value)
	assert.Equal(t, true, args["internetServiceEnabled"].Value)
	assert.Equal(t, int64(25000), args["internetPort"].Value)

	backup, err := fetchMysqlBackupConfig(c, "cdb-example1")
	require.NoError(t, err)
	assert.Equal(t, int64(7), *backup.BackupExpireDays)

	ssl, err := fetchMysqlSSLEnabled(c, "cdb-example1")
	require.NoError(t, err)
	assert.False(t, ssl)

	enc, err := fetchMysqlEncryption(c, "cdb-example1")
	require.NoError(t, err)
	assert.Equal(t, "YES", strVal(enc.Encryption))

	sgs, err := fetchMysqlSecurityGroupIDs(c, "cdb-example1")
	require.NoError(t, err)
	assert.Equal(t, []string{"sg-db"}, sgs)
}

func TestMysqlCodes(t *testing.T) {
	// Synthetic: the documented status and instance type codes and unknown ones; no target showed this.
	v := func(i int64) *int64 { return &i }
	assert.Equal(t, "isolated", mysqlStatus(v(5)))
	assert.Equal(t, "7", mysqlStatus(v(7)), "an undocumented code stays visible as its number")
	assert.Equal(t, "read-only", mysqlInstanceType(v(3)))
	assert.Equal(t, "", mysqlInstanceType(nil))

	closed := mysqlInstanceArgs("ap-guangzhou", &cdb.InstanceInfo{InstanceId: strPtr("cdb-x"), WanStatus: v(2)})
	assert.Equal(t, false, closed["internetServiceEnabled"].Value, "a closed internet address is not enabled")
}
