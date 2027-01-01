// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"
	"testing"
	"time"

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

func newMysqlTestClient(t *testing.T, api *fakeAPI) *cdb.Client {
	t.Helper()
	c, err := cdb.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)
	return c
}

func TestFetchMysqlAccounts(t *testing.T) {
	// Synthetic: 101 accounts served in pages of 100, in the JSON shape of
	// cdb/v20170320.DescribeAccountsResponseParams and AccountInfo
	// (tencentcloud-sdk-go v1.3.240); no target showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeAccounts", action)
		assert.Equal(t, "cdb-example1", params["InstanceId"])
		assert.Equal(t, float64(100), params["Limit"])
		if params["Offset"] == float64(100) {
			return `{"TotalCount":101,"Items":[{"User":"reporting","Host":"10.0.0.%","Notes":"read replica user",
				"ModifyTime":"2024-03-02 08:00:00","ModifyPasswordTime":"2024-03-01 08:00:00","MaxUserConnections":50,
				"AccountLockStatus":"locked"}],"RequestId":"r"}`
		}
		require.Equal(t, float64(0), params["Offset"])
		items := make([]string, 0, 100)
		for i := 0; i < 100; i++ {
			items = append(items, fmt.Sprintf(`{"User":"app%d","Host":"%%"}`, i))
		}
		return `{"TotalCount":101,"Items":[` + strings.Join(items, ",") + `],"RequestId":"r"}`
	})
	accounts, err := fetchMysqlAccounts(newMysqlTestClient(t, api), "cdb-example1")
	require.NoError(t, err)
	require.Len(t, accounts, 101)
	assert.Equal(t, []string{"DescribeAccounts", "DescribeAccounts"}, api.actions())

	last := mysqlAccountArgs("ap-guangzhou/cdb-example1", accounts[100])
	assert.Equal(t, "tencentcloud.mysql.instance.account/ap-guangzhou/cdb-example1/reporting@10.0.0.%", last["__id"].Value)
	assert.Equal(t, "reporting", last["user"].Value)
	assert.Equal(t, "10.0.0.%", last["host"].Value)
	assert.Equal(t, false, last["hostIsWildcard"].Value, "a host pattern narrower than % is not the wildcard")
	assert.Equal(t, "read replica user", last["description"].Value)
	assert.Equal(t, "locked", last["lockStatus"].Value)
	assert.Equal(t, int64(50), last["maxUserConnections"].Value)
	// Timestamps without an offset are China Standard Time.
	assert.Equal(t, time.Date(2024, 3, 2, 0, 0, 0, 0, time.UTC), *last["updatedAt"].Value.(*time.Time))
	assert.Equal(t, time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC), *last["passwordChangedAt"].Value.(*time.Time))

	first := mysqlAccountArgs("ap-guangzhou/cdb-example1", accounts[0])
	assert.Equal(t, true, first["hostIsWildcard"].Value)
}

func TestMysqlAccountArgs(t *testing.T) {
	// Synthetic: one user defined for two hosts, an account without a host
	// or optional values, and a zero timestamp; no target showed this.
	anyHost := mysqlAccountArgs("ap-guangzhou/cdb-a", &cdb.AccountInfo{User: strPtr("root"), Host: strPtr("%")})
	local := mysqlAccountArgs("ap-guangzhou/cdb-a", &cdb.AccountInfo{User: strPtr("root"), Host: strPtr("localhost")})
	other := mysqlAccountArgs("ap-guangzhou/cdb-b", &cdb.AccountInfo{User: strPtr("root"), Host: strPtr("%")})
	assert.NotEqual(t, anyHost["__id"].Value, local["__id"].Value, "the same user on two hosts is two accounts")
	assert.NotEqual(t, anyHost["__id"].Value, other["__id"].Value, "the same account on two instances is two accounts")
	assert.Equal(t, true, anyHost["hostIsWildcard"].Value)
	assert.Equal(t, false, local["hostIsWildcard"].Value)

	bare := mysqlAccountArgs("ap-guangzhou/cdb-a", &cdb.AccountInfo{User: strPtr("svc"), ModifyPasswordTime: strPtr("0000-00-00 00:00:00")})
	assert.Nil(t, bare["hostIsWildcard"].Value, "an absent host is unknown, not a restricted host")
	assert.Nil(t, bare["maxUserConnections"].Value)
	assert.Nil(t, bare["lockStatus"].Value)
	assert.Nil(t, bare["updatedAt"].Value)
	assert.Nil(t, bare["passwordChangedAt"].Value, "a zero timestamp is null, not year 0")
}

func TestFetchMysqlGlobalPrivileges(t *testing.T) {
	// Synthetic: JSON shape of cdb/v20170320.DescribeAccountPrivilegesResponseParams
	// (tencentcloud-sdk-go v1.3.240); no target showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeAccountPrivileges", action)
		assert.Equal(t, "cdb-example1", params["InstanceId"])
		assert.Equal(t, "admin", params["User"])
		assert.Equal(t, "%", params["Host"])
		return `{"GlobalPrivileges":["SELECT","PROCESS"],"DatabasePrivileges":[{"Database":"orders","Privileges":["DROP"]}],"RequestId":"r"}`
	})
	privs, err := fetchMysqlGlobalPrivileges(newMysqlTestClient(t, api), "cdb-example1", "admin", "%")
	require.NoError(t, err)
	assert.Equal(t, []any{"SELECT", "PROCESS"}, privs, "database privileges are not global privileges")
}

func TestFetchMysqlAudit(t *testing.T) {
	// Synthetic: JSON shape of cdb/v20170320.DescribeAuditInstanceListResponseParams
	// and InstanceDbAuditStatus (tencentcloud-sdk-go v1.3.240). The answer
	// also carries an instance that was not asked for; no target showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeAuditInstanceList", action)
		return `{"TotalCount":2,"Items":[{"InstanceId":"cdb-example10","AuditStatus":"OFF","LogExpireDay":7},
			{"InstanceId":"cdb-example1","AuditStatus":"ON","LogExpireDay":180}],"RequestId":"r"}`
	})
	c := newMysqlTestClient(t, api)
	audit, err := fetchMysqlAudit(c, "cdb-example1")
	require.NoError(t, err)
	require.NotNil(t, audit)
	assert.Equal(t, []any{map[string]any{"Name": "InstanceId", "ExactMatch": true, "Values": []any{"cdb-example1"}}}, api.calls[0].params["Filters"])
	assert.Equal(t, true, *mysqlAuditEnabled(audit))
	assert.Equal(t, int64(180), *mysqlAuditLogRetentionDays(audit))

	missing, err := fetchMysqlAudit(c, "cdb-example2")
	require.NoError(t, err)
	assert.Nil(t, missing, "an instance the list does not carry has no record")
}

func TestMysqlAuditDecoding(t *testing.T) {
	// Synthetic: the documented AuditStatus values, an undocumented one, and
	// records without a status or retention; no target showed this.
	assert.Equal(t, false, *mysqlAuditEnabled(&cdb.InstanceDbAuditStatus{AuditStatus: strPtr("OFF")}))
	assert.Nil(t, mysqlAuditEnabled(nil), "no record is unknown, not disabled")
	assert.Nil(t, mysqlAuditEnabled(&cdb.InstanceDbAuditStatus{}), "no status is unknown, not disabled")
	assert.Nil(t, mysqlAuditEnabled(&cdb.InstanceDbAuditStatus{AuditStatus: strPtr("PAUSED")}))
	assert.Nil(t, mysqlAuditLogRetentionDays(nil))
	assert.Nil(t, mysqlAuditLogRetentionDays(&cdb.InstanceDbAuditStatus{AuditStatus: strPtr("ON")}), "no retention is null, not 0 days")
}
