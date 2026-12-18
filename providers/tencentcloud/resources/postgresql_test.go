// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	postgres "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/postgres/v20170312"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestFetchPostgres(t *testing.T) {
	// Synthetic: shapes from the SDK models postgres/v20170312.DBInstance,
	// DBInstanceNetInfo, BackupPlan and DescribeDBInstanceSSLConfigResponseParams
	// (tencentcloud-sdk-go v1.3.235): an instance with an opened public
	// address, a default and a custom backup plan, SSL on, and TDE on with
	// one disabled and one enabled key.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		switch action {
		case "DescribeDBInstances":
			return `{"TotalCount":1,"DBInstanceSet":[{"DBInstanceId":"postgres-6bwgamo3","DBInstanceName":"analytics","Region":"ap-guangzhou",
				"Zone":"ap-guangzhou-3","DBInstanceStatus":"running","DBMajorVersion":"15","DBVersion":"15.1","DBEngine":"postgresql",
				"DBInstanceType":"primary","DBInstanceCpu":2,"DBInstanceMemory":4,"DBInstanceStorage":100,"DeletionProtection":true,"IsSupportTDE":1,
				"VpcId":"vpc-2at5y1pn","SubnetId":"subnet-1ed4w7to","CreateTime":"2024-01-01 00:00:00",
				"DBInstanceNetInfo":[
					{"Address":"","Ip":"10.0.0.9","Port":5432,"NetType":"private","Status":"opened"},
					{"Address":"postgres-6bwgamo3.sql.tencentcdb.com","Ip":"","Port":24000,"NetType":"public","Status":"opened"}]}],
				"RequestId":"r"}`
		case "DescribeBackupPlans":
			return `{"Plans":[{"PlanId":"custom-1","PlanType":"custom","BaseBackupRetentionPeriod":30},
				{"PlanId":"default","PlanType":"default","BaseBackupRetentionPeriod":7,"LogBackupRetentionPeriod":7}],"RequestId":"r"}`
		case "DescribeDBInstanceSSLConfig":
			return `{"SSLEnabled":true,"CACert":"-----BEGIN CERTIFICATE-----","RequestId":"r"}`
		case "DescribeDBInstanceSecurityGroups":
			return `{"SecurityGroupSet":[{"SecurityGroupId":"sg-pg"}],"RequestId":"r"}`
		case "DescribeEncryptionKeys":
			return `{"EncryptionKeys":[{"KeyId":"","IsEnabled":1},{"KeyId":"key-old","IsEnabled":0},{"KeyId":"key-tde","KeyAlias":"pg","IsEnabled":1,"KeyRegion":"ap-guangzhou"}],"RequestId":"r"}`
		}
		t.Fatalf("unexpected action %s", action)
		return ""
	})
	c, err := postgres.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)

	instances, err := fetchPostgresInstances(c)
	require.NoError(t, err)
	require.Len(t, instances, 1)
	args := postgresInstanceArgs("ap-guangzhou", instances[0])
	assert.Equal(t, true, args["publicAccessEnabled"].Value)
	assert.Equal(t, "postgres-6bwgamo3.sql.tencentcdb.com", args["publicAccessHost"].Value)
	assert.Equal(t, int64(24000), args["publicAccessPort"].Value)
	assert.Equal(t, "10.0.0.9", args["privateAccessIp"].Value)
	assert.Equal(t, true, args["deletionProtectionEnabled"].Value)
	assert.Equal(t, true, args["encrypted"].Value)

	plan, err := fetchPostgresBackupPlan(c, "postgres-6bwgamo3")
	require.NoError(t, err)
	assert.Equal(t, "default", strVal(plan.PlanId), "the system default plan wins over a custom one")

	on, err := fetchPostgresSSLEnabled(c, "postgres-6bwgamo3")
	require.NoError(t, err)
	assert.True(t, on)

	sgs, err := fetchPostgresSecurityGroupIDs(c, "postgres-6bwgamo3")
	require.NoError(t, err)
	assert.Equal(t, []string{"sg-pg"}, sgs)

	keyID, err := fetchPostgresEncryptionKeyID(c, "postgres-6bwgamo3")
	require.NoError(t, err)
	assert.Equal(t, "key-tde", keyID, "the enabled key wins over a disabled one")
}

func TestPostgresTDE(t *testing.T) {
	// Synthetic: the documented IsSupportTDE codes and an absent value; no target showed this.
	one, zero := int64(1), int64(0)
	assert.Equal(t, true, postgresTDE(&one).Value)
	assert.Equal(t, false, postgresTDE(&zero).Value)
	assert.Nil(t, postgresTDE(nil).Value, "absent is unknown, not unencrypted")
}

func TestPostgresKnownUnencrypted(t *testing.T) {
	// Synthetic: encrypted as decoded from IsSupportTDE 0, 1 and absent; no target showed this.
	off, _ := plugin.RawToTValue[bool](postgresTDE(common.Int64Ptr(0)).Value, nil)
	on, _ := plugin.RawToTValue[bool](postgresTDE(common.Int64Ptr(1)).Value, nil)
	unknown, _ := plugin.RawToTValue[bool](postgresTDE(nil).Value, nil)
	assert.True(t, postgresKnownUnencrypted(off))
	assert.False(t, postgresKnownUnencrypted(on))
	assert.False(t, postgresKnownUnencrypted(unknown), "unknown TDE still looks up the key")
}

func TestPostgresNetworkInfo(t *testing.T) {
	// Synthetic: a public address that exists but is closed; no target showed this.
	n := postgresNetworkInfo([]*postgres.DBInstanceNetInfo{
		{NetType: strPtr("public"), Status: strPtr("closed"), Address: strPtr("pg.example.com")},
		nil,
	})
	assert.False(t, n.publicOpen, "a closed public address is not public access")
	assert.Equal(t, "", n.publicHost)
}
