// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	rds_types "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestRdsKmsKey(t *testing.T) {
	t.Run("nil key ID sets null state", func(t *testing.T) {
		db := &mqlAwsRdsDbinstance{}
		result, err := db.kmsKey()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, db.KmsKey.IsNull())
		assert.True(t, db.KmsKey.IsSet())
	})

	t.Run("empty key ID sets null state", func(t *testing.T) {
		db := &mqlAwsRdsDbinstance{}
		empty := ""
		db.cacheKmsKeyId = &empty
		result, err := db.kmsKey()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, db.KmsKey.IsNull())
		assert.True(t, db.KmsKey.IsSet())
	})
}

func TestRdsPerformanceInsightsKmsKey(t *testing.T) {
	t.Run("nil key ID sets null state", func(t *testing.T) {
		db := &mqlAwsRdsDbinstance{}
		// cachePerformanceInsightsKmsKeyId is nil by default
		result, err := db.performanceInsightsKmsKey()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, db.PerformanceInsightsKmsKey.IsNull())
		assert.True(t, db.PerformanceInsightsKmsKey.IsSet())
	})

	t.Run("empty key ID sets null state", func(t *testing.T) {
		db := &mqlAwsRdsDbinstance{}
		empty := ""
		db.cachePerformanceInsightsKmsKeyId = &empty
		result, err := db.performanceInsightsKmsKey()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, db.PerformanceInsightsKmsKey.IsNull())
		assert.True(t, db.PerformanceInsightsKmsKey.IsSet())
	})
}

func TestMasterUserSecretArn(t *testing.T) {
	// Synthetic: the dict comes from masterUserSecretToDict, so the key the
	// accessor reads must be the key that function writes.
	arn := "arn:aws:secretsmanager:us-east-1:123456789012:secret:rds!cluster-0a1b2c3d-AbCdEf"
	dict := masterUserSecretToDict(&rds_types.MasterUserSecret{
		SecretArn:    aws.String(arn),
		KmsKeyId:     aws.String("arn:aws:kms:us-east-1:123456789012:key/1234"),
		SecretStatus: aws.String("active"),
	})
	assert.Equal(t, arn, masterUserSecretArn(dict))

	// Synthetic: no managed master password.
	assert.Equal(t, "", masterUserSecretArn(masterUserSecretToDict(nil)))
	assert.Equal(t, "", masterUserSecretArn(masterUserSecretToDict(&rds_types.MasterUserSecret{SecretStatus: aws.String("creating")})))
}

func TestRdsMasterCredentialsSecretNull(t *testing.T) {
	t.Run("instance without a managed master password", func(t *testing.T) {
		db := &mqlAwsRdsDbinstance{}
		result, err := db.masterCredentialsSecret()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, db.MasterCredentialsSecret.IsNull())
		assert.True(t, db.MasterCredentialsSecret.IsSet())
	})

	t.Run("cluster without a managed master password", func(t *testing.T) {
		c := &mqlAwsRdsDbcluster{}
		result, err := c.masterCredentialsSecret()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, c.MasterCredentialsSecret.IsNull())
		assert.True(t, c.MasterCredentialsSecret.IsSet())
	})
}

func TestRdsClusterMonitoringRole(t *testing.T) {
	t.Run("empty arn sets null state", func(t *testing.T) {
		c := &mqlAwsRdsDbcluster{}
		result, err := c.monitoringRole()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, c.MonitoringRole.IsNull())
		assert.True(t, c.MonitoringRole.IsSet())
	})
}

func TestRdsClusterDbClusterParameterGroup(t *testing.T) {
	t.Run("empty parameter group name sets null state", func(t *testing.T) {
		c := &mqlAwsRdsDbcluster{}
		result, err := c.dbClusterParameterGroup()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, c.DbClusterParameterGroup.IsNull())
		assert.True(t, c.DbClusterParameterGroup.IsSet())
	})
}

func TestRdsDbInstanceActivityStreamKmsKey(t *testing.T) {
	t.Run("nil key ID sets null state", func(t *testing.T) {
		db := &mqlAwsRdsDbinstance{}
		result, err := db.activityStreamKmsKey()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, db.ActivityStreamKmsKey.IsNull())
		assert.True(t, db.ActivityStreamKmsKey.IsSet())
	})
}

func TestRdsClusterKmsKey(t *testing.T) {
	t.Run("nil key ID sets null state", func(t *testing.T) {
		c := &mqlAwsRdsDbcluster{}
		result, err := c.kmsKey()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, c.KmsKey.IsNull())
		assert.True(t, c.KmsKey.IsSet())
	})
}

func TestRdsClusterActivityStreamKmsKey(t *testing.T) {
	t.Run("nil key ID sets null state", func(t *testing.T) {
		c := &mqlAwsRdsDbcluster{}
		result, err := c.activityStreamKmsKey()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, c.ActivityStreamKmsKey.IsNull())
		assert.True(t, c.ActivityStreamKmsKey.IsSet())
	})
}

func TestRdsSnapshotKmsKey(t *testing.T) {
	t.Run("nil key ID sets null state", func(t *testing.T) {
		s := &mqlAwsRdsSnapshot{}
		result, err := s.kmsKey()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, s.KmsKey.IsNull())
		assert.True(t, s.KmsKey.IsSet())
	})
}

func TestRdsBackupSettingKmsKey(t *testing.T) {
	t.Run("nil key ID sets null state", func(t *testing.T) {
		b := &mqlAwsRdsBackupsetting{}
		result, err := b.kmsKey()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, b.KmsKey.IsNull())
		assert.True(t, b.KmsKey.IsSet())
	})
}

func TestRdsProxyVpc(t *testing.T) {
	t.Run("nil VPC ID sets null state", func(t *testing.T) {
		p := &mqlAwsRdsProxy{}
		result, err := p.vpc()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, p.Vpc.IsNull())
		assert.True(t, p.Vpc.IsSet())
	})
}

func TestRdsProxyIamRole(t *testing.T) {
	t.Run("nil role ARN sets null state", func(t *testing.T) {
		p := &mqlAwsRdsProxy{}
		result, err := p.iamRole()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, p.IamRole.IsNull())
		assert.True(t, p.IamRole.IsSet())
	})
}

func TestRdsEventSubscriptionSnsTopic(t *testing.T) {
	t.Run("empty SNS topic ARN sets null state", func(t *testing.T) {
		e := &mqlAwsRdsEventSubscription{}
		result, err := e.snsTopic()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, e.SnsTopic.IsNull())
		assert.True(t, e.SnsTopic.IsSet())
	})
}

func TestRdsDbInstanceAssociatedRoleIamRole(t *testing.T) {
	t.Run("empty role ARN sets null state", func(t *testing.T) {
		r := &mqlAwsRdsDbinstanceAssociatedRole{}
		result, err := r.iamRole()
		require.NoError(t, err)
		require.Nil(t, result)
		assert.True(t, r.IamRole.IsNull())
		assert.True(t, r.IamRole.IsSet())
	})
}

func TestNewRdsAssociatedRoles(t *testing.T) {
	runtime := testRuntime()
	clusterArn := "arn:aws:rds:us-east-1:123456789012:cluster:aurora-ml"
	instanceArn := "arn:aws:rds:us-east-1:123456789012:db:aurora-ml-1"
	bedrockRole := "arn:aws:iam::123456789012:role/aurora-bedrock"

	// Synthetic: one role attached to a cluster for two features, plus a role
	// attached without a feature.
	clusterRoles, err := newRdsAssociatedRoles(runtime, clusterArn, []rdsAssociatedRole{
		{roleArn: aws.String(bedrockRole), featureName: aws.String("Bedrock"), status: aws.String("ACTIVE")},
		{roleArn: aws.String(bedrockRole), featureName: aws.String("SageMaker"), status: aws.String("PENDING")},
		{roleArn: aws.String("arn:aws:iam::123456789012:role/s3"), featureName: nil, status: aws.String("ACTIVE")},
	})
	require.NoError(t, err)
	require.Len(t, clusterRoles, 3)

	first := clusterRoles[0].(*mqlAwsRdsDbinstanceAssociatedRole)
	second := clusterRoles[1].(*mqlAwsRdsDbinstanceAssociatedRole)
	third := clusterRoles[2].(*mqlAwsRdsDbinstanceAssociatedRole)
	assert.Equal(t, "Bedrock", first.FeatureName.Data)
	assert.Equal(t, "ACTIVE", first.Status.Data)
	assert.Equal(t, "SageMaker", second.FeatureName.Data)
	assert.Equal(t, "PENDING", second.Status.Data)
	assert.Equal(t, bedrockRole, second.cacheRoleArn)
	assert.Equal(t, "", third.FeatureName.Data)
	assert.NotEqual(t, first.__id, second.__id)

	// Synthetic: the same role and feature on a member instance is a separate
	// association and must not be served from the cluster's cache entry.
	instanceRoles, err := newRdsAssociatedRoles(runtime, instanceArn, []rdsAssociatedRole{
		{roleArn: aws.String(bedrockRole), featureName: aws.String("Bedrock"), status: aws.String("INVALID")},
	})
	require.NoError(t, err)
	inst := instanceRoles[0].(*mqlAwsRdsDbinstanceAssociatedRole)
	assert.NotEqual(t, first.__id, inst.__id)
	assert.Equal(t, "INVALID", inst.Status.Data)
}

func TestNewMqlAwsRdsRecommendation(t *testing.T) {
	runtime := testRuntime()
	createdAt := time.Date(2026, time.August, 5, 12, 0, 0, 0, time.UTC)
	updatedAt := createdAt.Add(time.Hour)

	recommendation := rds_types.DBRecommendation{
		RecommendationId:   aws.String("rec-123"),
		TypeId:             aws.String("engine-version-upgrade"),
		Severity:           aws.String("high"),
		Status:             aws.String("active"),
		CreatedTime:        &createdAt,
		UpdatedTime:        &updatedAt,
		Detection:          aws.String("The instance is not running the latest minor engine version"),
		Recommendation:     aws.String("Upgrade to the latest minor engine version"),
		Description:        aws.String("The latest minor version includes security fixes"),
		Reason:             aws.String("A newer minor engine version is available"),
		Impact:             aws.String("Data security is at risk"),
		Category:           aws.String("security"),
		Source:             aws.String("RDS"),
		TypeDetection:      aws.String("Database resources are not running the latest minor version"),
		TypeRecommendation: aws.String("Upgrade database resources to the latest minor version"),
		AdditionalInfo:     aws.String("Minor upgrades are backward-compatible"),
		Links: []rds_types.DocLink{{
			Text: aws.String("Upgrade documentation"),
			Url:  aws.String("https://docs.aws.amazon.com/rds/"),
		}},
		RecommendedActions: []rds_types.RecommendedAction{{
			ActionId:    aws.String("action-123"),
			Title:       aws.String("Upgrade the instance"),
			Description: aws.String("Modify the DB instance engine version"),
			Operation:   aws.String("ModifyDBInstance"),
			Parameters: []rds_types.RecommendedActionParameter{{
				Key:   aws.String("EngineVersion"),
				Value: aws.String("16.4"),
			}},
			ApplyModes: []string{"immediately", "next-maintenance-window"},
			Status:     aws.String("ready"),
			ContextAttributes: []rds_types.ContextAttribute{{
				Key:   aws.String("CurrentEngineVersion"),
				Value: aws.String("16.3"),
			}},
		}},
	}

	got, err := newMqlAwsRdsRecommendation(runtime, "arn:aws:rds:us-east-1:123456789012:db:test", 0, recommendation)
	require.NoError(t, err)

	assert.Equal(t, "rec-123", got.Id.Data)
	assert.Equal(t, "security", got.Category.Data)
	assert.Equal(t, "high", got.Severity.Data)
	assert.Equal(t, "active", got.Status.Data)
	assert.Equal(t, createdAt, *got.CreatedAt.Data)
	require.Len(t, got.Links.Data, 1)
	assert.Equal(t, "https://docs.aws.amazon.com/rds/", got.Links.Data[0].(map[string]any)["url"])

	require.Len(t, got.Actions.Data, 1)
	action := got.Actions.Data[0].(*mqlAwsRdsRecommendationAction)
	assert.Equal(t, "ModifyDBInstance", action.Operation.Data)
	assert.Equal(t, "16.4", action.Parameters.Data["EngineVersion"])
	assert.Equal(t, "16.3", action.ContextAttributes.Data["CurrentEngineVersion"])
	assert.Equal(t, []any{"immediately", "next-maintenance-window"}, action.ApplyModes.Data)
}

func TestInstanceProfileArn(t *testing.T) {
	// Synthetic: RDS Custom reports the profile as an ARN or as a bare name.
	assert.Equal(t, "arn:aws:iam::123456789012:instance-profile/AWSRDSCustomProfile",
		instanceProfileArn("123456789012", "AWSRDSCustomProfile"))
	assert.Equal(t, "arn:aws:iam::123456789012:instance-profile/path/AWSRDSCustomProfile",
		instanceProfileArn("123456789012", "arn:aws:iam::123456789012:instance-profile/path/AWSRDSCustomProfile"))
	assert.Equal(t, "", instanceProfileArn("123456789012", ""))
}

func TestRdsInstancePort(t *testing.T) {
	// Synthetic: DescribeDBInstances sends DbInstancePort 0 next to the
	// endpoint, and no endpoint while an instance is being created.
	assert.Equal(t, aws.Int32(5432), rdsInstancePort(rds_types.DBInstance{
		DbInstancePort: aws.Int32(0), Endpoint: &rds_types.Endpoint{Port: aws.Int32(5432)},
	}))
	assert.Equal(t, aws.Int32(3306), rdsInstancePort(rds_types.DBInstance{DbInstancePort: aws.Int32(3306)}))
	assert.Nil(t, rdsInstancePort(rds_types.DBInstance{DbInstancePort: aws.Int32(0)}))
	assert.Nil(t, rdsInstancePort(rds_types.DBInstance{Endpoint: &rds_types.Endpoint{}}))
}

func TestRdsClusterLogExports(t *testing.T) {
	read := func(exports []string) *mqlAwsRdsDbcluster {
		c, err := newMqlAwsRdsCluster(testRuntime(), "us-east-1", "123456789012", rds_types.DBCluster{
			DBClusterArn:                 aws.String("arn:aws:rds:us-east-1:123456789012:cluster:orders"),
			EnabledCloudwatchLogsExports: exports,
		})
		require.NoError(t, err)
		return c
	}
	// Synthetic: a cluster that exports two log types, then one that exports none.
	assert.Equal(t, []any{"audit", "error"}, read([]string{"audit", "error"}).EnabledCloudwatchLogsExports.Data)
	none := read(nil).EnabledCloudwatchLogsExports
	assert.False(t, none.IsNull())
	assert.Empty(t, none.Data)
}

func TestRdsInstanceIsClusterWriter(t *testing.T) {
	cluster := func(id, region string, members ...rds_types.DBClusterMember) *mqlAwsRdsDbcluster {
		c := &mqlAwsRdsDbcluster{Id: setString(id), Region: setString(region)}
		c.cacheMembers = members
		return c
	}
	member := func(id string, writer *bool) rds_types.DBClusterMember {
		return rds_types.DBClusterMember{DBInstanceIdentifier: aws.String(id), IsClusterWriter: writer}
	}
	// Synthetic: two Regions each with a cluster that shares the identifier and
	// has the writer and reader the other way round.
	clusters := []any{
		cluster("orders", "us-east-1", member("orders-a", aws.Bool(true)), member("orders-b", aws.Bool(false))),
		cluster("orders", "eu-west-1", member("orders-a", aws.Bool(false)), member("orders-b", aws.Bool(true)), member("orders-c", nil)),
	}
	for _, tc := range []struct {
		name, cluster, instance, region string
		want, null                      bool
	}{
		{name: "writer", cluster: "orders", instance: "orders-a", region: "us-east-1", want: true},
		{name: "reader", cluster: "orders", instance: "orders-b", region: "us-east-1"},
		{name: "named like the other Region's writer", cluster: "orders", instance: "orders-a", region: "eu-west-1"},
		{name: "role not reported", cluster: "orders", instance: "orders-c", region: "eu-west-1", null: true},
		{name: "cluster not listed", cluster: "missing", instance: "missing-a", region: "us-east-1", null: true},
		{name: "no cluster", instance: "standalone", region: "us-east-1", null: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := testRuntime()
			parent, err := rdsGetParent(rt)
			require.NoError(t, err)
			parent.Clusters = plugin.TValue[[]any]{Data: clusters, State: plugin.StateIsSet}
			db := &mqlAwsRdsDbinstance{
				MqlRuntime: rt, Region: setString(tc.region),
				DbInstanceIdentifier: setString(tc.instance), DbClusterIdentifier: setString(tc.cluster),
			}
			got := db.GetIsClusterWriter()
			require.NoError(t, got.Error)
			assert.Equal(t, tc.null, got.IsNull())
			assert.Equal(t, tc.want, got.Data)
		})
	}
}

// Synthetic: the constructor keeps the member roles the field reads.
func TestRdsClusterKeepsMemberRoles(t *testing.T) {
	rt := testRuntime()
	parent, err := rdsGetParent(rt)
	require.NoError(t, err)
	parent.Instances = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
	c, err := newMqlAwsRdsCluster(rt, "us-east-1", "123456789012", rds_types.DBCluster{
		DBClusterArn:     aws.String("arn:aws:rds:us-east-1:123456789012:cluster:orders"),
		DBClusterMembers: []rds_types.DBClusterMember{{DBInstanceIdentifier: aws.String("orders-a"), IsClusterWriter: aws.Bool(true)}},
	})
	require.NoError(t, err)
	require.Len(t, c.cacheMembers, 1)
	assert.Equal(t, "orders-a", *c.cacheMembers[0].DBInstanceIdentifier)
}
