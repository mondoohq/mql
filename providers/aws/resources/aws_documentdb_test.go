// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	docdb_types "github.com/aws/aws-sdk-go-v2/service/docdb/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestDocdbLogExportsEnabled(t *testing.T) {
	cases := []struct {
		name         string
		exports      []string
		wantAudit    bool
		wantProfiler bool
	}{
		{"empty", nil, false, false},
		{"audit only", []string{"audit"}, true, false},
		{"profiler only", []string{"profiler"}, false, true},
		{"both", []string{"audit", "profiler"}, true, true},
		{"both plus unrelated", []string{"audit", "general", "profiler", "slowquery"}, true, true},
		{"unrelated only", []string{"general", "slowquery"}, false, false},
		// case-sensitive: AWS sends lowercase, anything else should not match
		{"wrong case", []string{"AUDIT", "Profiler"}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			audit, profiler := docdbLogExportsEnabled(tc.exports)
			assert.Equal(t, tc.wantAudit, audit, "audit mismatch")
			assert.Equal(t, tc.wantProfiler, profiler, "profiler mismatch")
		})
	}
}

func TestDocdbInstancePendingModifiedValues(t *testing.T) {
	t.Run("nil input returns empty map", func(t *testing.T) {
		out := docdbInstancePendingModifiedValues(nil)
		assert.NotNil(t, out)
		assert.Empty(t, out)
	})

	t.Run("populated fields are stringified", func(t *testing.T) {
		in := &docdb_types.PendingModifiedValues{
			AllocatedStorage:        aws.Int32(200),
			BackupRetentionPeriod:   aws.Int32(7),
			CACertificateIdentifier: aws.String("rds-ca-rsa2048-g1"),
			DBInstanceClass:         aws.String("db.r6g.large"),
			DBInstanceIdentifier:    aws.String("docdb-1"),
			DBSubnetGroupName:       aws.String("default"),
			EngineVersion:           aws.String("5.0.0"),
			Iops:                    aws.Int32(3000),
			LicenseModel:            aws.String("postgresql-license"),
			MultiAZ:                 aws.Bool(true),
			Port:                    aws.Int32(27017),
			StorageType:             aws.String("standard"),
		}
		out := docdbInstancePendingModifiedValues(in)
		assert.Equal(t, "200", out["allocatedStorage"])
		assert.Equal(t, "7", out["backupRetentionPeriod"])
		assert.Equal(t, "rds-ca-rsa2048-g1", out["caCertificateIdentifier"])
		assert.Equal(t, "db.r6g.large", out["dbInstanceClass"])
		assert.Equal(t, "docdb-1", out["dbInstanceIdentifier"])
		assert.Equal(t, "default", out["dbSubnetGroupName"])
		assert.Equal(t, "5.0.0", out["engineVersion"])
		assert.Equal(t, "3000", out["iops"])
		assert.Equal(t, "postgresql-license", out["licenseModel"])
		assert.Equal(t, "true", out["multiAZ"])
		assert.Equal(t, "27017", out["port"])
		assert.Equal(t, "standard", out["storageType"])
	})

	t.Run("master password is redacted, never returned verbatim", func(t *testing.T) {
		in := &docdb_types.PendingModifiedValues{
			MasterUserPassword: aws.String("super-secret-actual-password"),
		}
		out := docdbInstancePendingModifiedValues(in)
		assert.Equal(t, "<redacted>", out["masterUserPassword"])
		assert.NotContains(t, out["masterUserPassword"], "super-secret")
	})

	t.Run("pending log exports populate enable/disable lists", func(t *testing.T) {
		in := &docdb_types.PendingModifiedValues{
			PendingCloudwatchLogsExports: &docdb_types.PendingCloudwatchLogsExports{
				LogTypesToEnable:  []string{"audit"},
				LogTypesToDisable: []string{"profiler"},
			},
		}
		out := docdbInstancePendingModifiedValues(in)
		assert.Contains(t, out, "logTypesToEnable")
		assert.Contains(t, out, "logTypesToDisable")
		assert.Contains(t, out["logTypesToEnable"].(string), "audit")
		assert.Contains(t, out["logTypesToDisable"].(string), "profiler")
	})

	t.Run("only set fields appear in output", func(t *testing.T) {
		in := &docdb_types.PendingModifiedValues{
			Port: aws.Int32(27017),
		}
		out := docdbInstancePendingModifiedValues(in)
		assert.Equal(t, "27017", out["port"])
		assert.NotContains(t, out, "engineVersion")
		assert.NotContains(t, out, "dbInstanceClass")
		assert.NotContains(t, out, "masterUserPassword")
	})
}

func TestDocdbIsArn(t *testing.T) {
	cases := map[string]bool{
		"":                                      false,
		"arn":                                   false,
		"arn:":                                  false,
		"arn:a":                                 true,
		"arn:aws:rds:us-east-1:123:cluster/foo": true,
		"my-cluster":                            false,
		"https://example.com":                   false,
	}
	for input, want := range cases {
		t.Run(input, func(t *testing.T) {
			assert.Equal(t, want, docdbIsArn(input))
		})
	}
}

func TestServerlessV2Capacity(t *testing.T) {
	// Measured: DocumentDB 8.0.2 cluster in us-east-1, 2026-11-02, created with
	// MinCapacity=0.5 and MaxCapacity=2; DescribeDBClusters returned the same
	// bounds and the live scan reported 0.5 and 2.
	cfg := &docdb_types.ServerlessV2ScalingConfigurationInfo{
		MinCapacity: aws.Float64(0.5),
		MaxCapacity: aws.Float64(2),
	}
	assert.Equal(t, 0.5, serverlessV2Capacity(cfg, false).Value)
	assert.Equal(t, 2.0, serverlessV2Capacity(cfg, true).Value)

	// Synthetic: a provisioned cluster with no serverless scaling, and a
	// configuration naming only one bound; no cluster showed these.

	assert.Nil(t, serverlessV2Capacity(nil, false).Value)
	assert.Nil(t, serverlessV2Capacity(nil, true).Value)
	onlyMax := &docdb_types.ServerlessV2ScalingConfigurationInfo{MaxCapacity: aws.Float64(16)}
	assert.Nil(t, serverlessV2Capacity(onlyMax, false).Value)
	assert.Equal(t, 16.0, serverlessV2Capacity(onlyMax, true).Value)
}

func TestDocumentdbInstanceIsClusterWriter(t *testing.T) {
	cluster := func(id, region string, writer *string) *mqlAwsDocumentdbCluster {
		c := &mqlAwsDocumentdbCluster{ClusterIdentifier: setString(id), Region: setString(region)}
		c.cacheWriterIdentifier = writer
		return c
	}
	// Synthetic: two Regions each with a cluster and a writer of its own that
	// share the cluster identifier.
	clusters := []any{
		cluster("orders", "us-east-1", aws.String("orders-a")),
		cluster("orders", "eu-west-1", aws.String("orders-b")),
		cluster("headless", "us-east-1", nil),
	}
	read := func(clusterID, name, region string) *plugin.TValue[bool] {
		rt := testRuntime()
		parent, err := docdbGetParent(rt)
		require.NoError(t, err)
		parent.Clusters = plugin.TValue[[]any]{Data: clusters, State: plugin.StateIsSet}
		inst := &mqlAwsDocumentdbInstance{MqlRuntime: rt, Name: setString(name), Region: setString(region)}
		inst.cacheClusterIdentifier = &clusterID
		return inst.GetIsClusterWriter()
	}

	for _, tc := range []struct {
		name, cluster, instance, region string
		want                            bool
	}{
		{"writer in the first Region", "orders", "orders-a", "us-east-1", true},
		{"writer in the second Region", "orders", "orders-b", "eu-west-1", true},
		{"named like the other Region's writer", "orders", "orders-a", "eu-west-1", false},
		{"cluster without a writer", "headless", "headless-a", "us-east-1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := read(tc.cluster, tc.instance, tc.region)
			require.NoError(t, got.Error)
			assert.False(t, got.IsNull())
			assert.Equal(t, tc.want, got.Data)
		})
	}

	got := read("missing", "missing-a", "us-east-1")
	require.NoError(t, got.Error)
	assert.True(t, got.IsNull(), "the writer of a cluster that was not listed is unknown")
}

func TestDocumentdbClusterMasterUserSecret(t *testing.T) {
	const arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:rds!cluster-0a1b2c3d-AbCdEf"
	build := func(secret *docdb_types.ClusterMasterUserSecret) *mqlAwsDocumentdbCluster {
		c, err := newMqlAwsDocumentdbCluster(testRuntime(), "us-east-1", "123456789012", docdb_types.DBCluster{
			DBClusterArn:     aws.String("arn:aws:rds:us-east-1:123456789012:cluster:orders"),
			MasterUserSecret: secret,
		})
		require.NoError(t, err)
		return c
	}

	// Synthetic: DocumentDB manages the password in Secrets Manager.
	c := build(&docdb_types.ClusterMasterUserSecret{
		SecretArn:    aws.String(arn),
		KmsKeyId:     aws.String("arn:aws:kms:us-east-1:123456789012:key/1234"),
		SecretStatus: aws.String("active"),
	})
	assert.Equal(t, map[string]any{
		"secretArn":    arn,
		"kmsKeyId":     "arn:aws:kms:us-east-1:123456789012:key/1234",
		"secretStatus": "active",
	}, c.MasterUserSecret.Data)

	// Synthetic: the password is managed elsewhere.
	c = build(nil)
	assert.True(t, c.MasterUserSecret.IsNull())
	secret := c.GetMasterCredentialsSecret()
	require.NoError(t, secret.Error)
	assert.True(t, secret.IsNull())
}
