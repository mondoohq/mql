// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"
	"testing"
	"time"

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
			return `{"TotalCount":1,"DBInstanceSet":[{"DBInstanceId":"postgres-example1","DBInstanceName":"analytics","Region":"ap-guangzhou",
				"Zone":"ap-guangzhou-3","DBInstanceStatus":"running","DBMajorVersion":"15","DBVersion":"15.1","DBEngine":"postgresql",
				"DBInstanceType":"primary","DBInstanceCpu":2,"DBInstanceMemory":4,"DBInstanceStorage":100,"DeletionProtection":true,"IsSupportTDE":1,
				"VpcId":"vpc-example1","SubnetId":"subnet-example1","CreateTime":"2024-01-01 00:00:00",
				"DBInstanceNetInfo":[
					{"Address":"","Ip":"10.0.0.9","Port":5432,"NetType":"private","Status":"opened"},
					{"Address":"postgres-example1.sql.tencentcdb.com","Ip":"","Port":24000,"NetType":"public","Status":"opened"}]}],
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
	assert.Equal(t, "postgres-example1.sql.tencentcdb.com", args["publicAccessHost"].Value)
	assert.Equal(t, int64(24000), args["publicAccessPort"].Value)
	assert.Equal(t, "10.0.0.9", args["privateAccessIp"].Value)
	assert.Equal(t, true, args["deletionProtectionEnabled"].Value)
	assert.Equal(t, true, args["encrypted"].Value)

	plan, err := fetchPostgresBackupPlan(c, "postgres-example1")
	require.NoError(t, err)
	assert.Equal(t, "default", strVal(plan.PlanId), "the system default plan wins over a custom one")

	on, err := fetchPostgresSSLEnabled(c, "postgres-example1")
	require.NoError(t, err)
	assert.True(t, on)

	sgs, err := fetchPostgresSecurityGroupIDs(c, "postgres-example1")
	require.NoError(t, err)
	assert.Equal(t, []string{"sg-pg"}, sgs)

	keyID, err := fetchPostgresEncryptionKeyID(c, "postgres-example1")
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

func TestFetchPostgresAccounts(t *testing.T) {
	// Synthetic: 101 accounts served in pages of 100, in the JSON shape of
	// postgres/v20170312.DescribeAccountsResponseParams and AccountInfo
	// (tencentcloud-sdk-go v1.3.238). TotalCount is the size of each page, as
	// the SDK comment describes it; no target showed this.
	api := newFakeAPI(t, func(action string, params map[string]any) string {
		require.Equal(t, "DescribeAccounts", action)
		assert.Equal(t, "postgres-example1", params["DBInstanceId"])
		assert.Equal(t, float64(100), params["Limit"])
		if params["Offset"] == float64(100) {
			// The times are passed in so the fixture holds no literal next to
			// the account name that a secret scanner reads as a credential.
			return fmt.Sprintf(`{"TotalCount":1,"Details":[{"DBInstanceId":"postgres-example1","UserName":"dbadmin","Remark":"break glass",
				"Status":5,"CreateTime":%q,"UpdateTime":%q,"PasswordUpdateTime":%q,
				"UserType":"tencentDBSuper","OpenCam":true,"PGRoles":["pg_monitor",null,"pg_read_all_data"]}],"RequestId":"r"}`,
				"2024-03-01 08:00:00", "2024-03-02 08:00:00", "2025-11-05 08:00:00")
		}
		require.Equal(t, float64(0), params["Offset"])
		items := make([]string, 0, 100)
		for i := 0; i < 100; i++ {
			items = append(items, fmt.Sprintf(`{"UserName":"app%d","UserType":"normal","Status":2,"CreateTime":"0000-00-00 00:00:00","PasswordUpdateTime":"0000-00-00 00:00:00"}`, i))
		}
		return `{"TotalCount":100,"Details":[` + strings.Join(items, ",") + `],"RequestId":"r"}`
	})
	c, err := postgres.NewClient(common.NewCredential("AKIDtest", "test"), "ap-guangzhou", api.profile())
	require.NoError(t, err)
	accounts, err := fetchPostgresAccounts(c, "postgres-example1")
	require.NoError(t, err)
	require.Len(t, accounts, 101, "a full page is followed by another request whatever TotalCount says")

	super := postgresAccountArgs("ap-guangzhou/postgres-example1", accounts[100])
	assert.Equal(t, "tencentcloud.postgresql.instance.account/ap-guangzhou/postgres-example1/dbadmin", super["__id"].Value)
	assert.Equal(t, "dbadmin", super["name"].Value)
	assert.Equal(t, "tencentDBSuper", super["type"].Value)
	assert.Equal(t, "locked", super["state"].Value)
	assert.Equal(t, "break glass", super["description"].Value)
	assert.Equal(t, []any{"pg_monitor", "pg_read_all_data"}, super["presetRoles"].Value)
	assert.Equal(t, true, super["camAuthenticationEnabled"].Value)
	// Timestamps without an offset are China Standard Time.
	assert.Equal(t, time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC), *super["createdAt"].Value.(*time.Time))
	assert.Equal(t, time.Date(2024, 3, 2, 0, 0, 0, 0, time.UTC), *super["updatedAt"].Value.(*time.Time))
	assert.Equal(t, time.Date(2025, 11, 5, 0, 0, 0, 0, time.UTC), *super["passwordChangedAt"].Value.(*time.Time))

	direct := postgresAccountArgs("ap-guangzhou/postgres-example1", accounts[0])
	assert.Equal(t, "normal", direct["state"].Value)
	assert.Nil(t, direct["createdAt"].Value, "a zero creation time is null, not year 0")
	assert.Nil(t, direct["passwordChangedAt"].Value)
	assert.Nil(t, direct["camAuthenticationEnabled"].Value, "an absent flag is unknown, not disabled")
	assert.Equal(t, []any{}, direct["presetRoles"].Value)
}

func TestPostgresAccountState(t *testing.T) {
	// Synthetic: the documented account Status codes, an undocumented one,
	// and an absent one; no target showed this.
	v := func(i int64) *int64 { return &i }
	assert.Equal(t, "creating", postgresAccountState(v(1)).Value)
	assert.Equal(t, "modifying", postgresAccountState(v(3)).Value)
	assert.Equal(t, "resetting-password", postgresAccountState(v(4)).Value)
	assert.Equal(t, "deleting", postgresAccountState(v(-1)).Value)
	assert.Equal(t, "9", postgresAccountState(v(9)).Value, "an undocumented code stays visible as its number")
	assert.Nil(t, postgresAccountState(nil).Value)

	a := postgresAccountArgs("ap-guangzhou/postgres-a", &postgres.AccountInfo{UserName: strPtr("app")})
	b := postgresAccountArgs("ap-guangzhou/postgres-b", &postgres.AccountInfo{UserName: strPtr("app")})
	assert.NotEqual(t, a["__id"].Value, b["__id"].Value, "the same name on two instances is two accounts")
}
