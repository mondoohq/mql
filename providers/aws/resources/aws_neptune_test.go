// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/neptune"
	neptune_types "github.com/aws/aws-sdk-go-v2/service/neptune/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNeptuneClusterRefMatches(t *testing.T) {
	const arn = "arn:aws:rds:us-east-1:123456789012:cluster:graph"
	// Synthetic: a reference by ARN matches in any region.
	assert.True(t, neptuneClusterRefMatches(arn, arn, "graph", false))
	// Synthetic: a bare identifier matches only in the referring region.
	assert.True(t, neptuneClusterRefMatches("graph", arn, "graph", true))
	assert.False(t, neptuneClusterRefMatches("graph", arn, "graph", false))
	assert.False(t, neptuneClusterRefMatches("other", arn, "graph", true))
	assert.False(t, neptuneClusterRefMatches("", arn, "", true))
}

func TestNeptuneSnapshotSharedWith(t *testing.T) {
	restore := func(values ...string) []neptune_types.DBClusterSnapshotAttribute {
		return []neptune_types.DBClusterSnapshotAttribute{
			{AttributeName: aws.String("other"), AttributeValues: []string{"999999999999"}},
			{AttributeName: aws.String("restore"), AttributeValues: values},
		}
	}
	// Measured: a Neptune cluster snapshot in eu-west-3, 2026-12-29, while it
	// was public and after the public access was removed.
	assert.Equal(t, []any{"all"}, neptuneSnapshotSharedWith(restore("all")))
	assert.Empty(t, neptuneSnapshotSharedWith(restore()))
	// Synthetic: one named account, and no restore attribute at all. The
	// attribute "other" never names an account that may restore.
	assert.Equal(t, []any{"111122223333"}, neptuneSnapshotSharedWith(restore("111122223333")))
	assert.Empty(t, neptuneSnapshotSharedWith(nil))
}

func TestNeptuneClusterSubnets(t *testing.T) {
	stub := func(t *testing.T, calls *int, answer func() (any, error)) *mqlAwsNeptuneCluster {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			in, ok := params.(*neptune.DescribeDBSubnetGroupsInput)
			if !ok || aws.ToString(in.DBSubnetGroupName) != "graph" {
				return nil, fmt.Errorf("unexpected call %T", params)
			}
			*calls++
			return answer()
		})
		return &mqlAwsNeptuneCluster{MqlRuntime: rt, Region: setString("us-east-1"), SubnetGroup: setString("graph")}
	}

	// Synthetic: the refusal of a role without rds:DescribeDBSubnetGroups.
	denied := func() (any, error) {
		return nil, awsAPIErr(403, "AccessDenied", "User is not authorized to perform: rds:DescribeDBSubnetGroups")
	}
	t.Run("refused, structured errors off", func(t *testing.T) {
		requireStructuredErrorsOff(t)
		calls := 0
		got := stub(t, &calls, denied).GetSubnets()
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull(), "a refused read is not an empty list")
	})
	t.Run("refused, structured errors on", func(t *testing.T) {
		enableStructuredErrors(t)
		calls := 0
		requireForbidden(t, stub(t, &calls, denied).GetSubnets().Error, "rds:DescribeDBSubnetGroups")
	})

	// Synthetic: two clusters in one subnet group; no target showed this.
	t.Run("one call per subnet group", func(t *testing.T) {
		calls := 0
		cluster := stub(t, &calls, func() (any, error) {
			return &neptune.DescribeDBSubnetGroupsOutput{DBSubnetGroups: []neptune_types.DBSubnetGroup{{
				Subnets: []neptune_types.Subnet{{SubnetIdentifier: aws.String("subnet-1")}, {}, {SubnetIdentifier: aws.String("subnet-2")}},
			}}}, nil
		})
		root, err := CreateResource(cluster.MqlRuntime, ResourceAwsNeptune, nil)
		require.NoError(t, err)
		for range 2 {
			ids, err := root.(*mqlAwsNeptune).subnetIdsOf("us-east-1", "graph")
			require.NoError(t, err)
			assert.Equal(t, []string{"subnet-1", "subnet-2"}, ids)
		}
		assert.Equal(t, 1, calls)
	})
}

func TestNeptuneInstancePort(t *testing.T) {
	// Measured: a Neptune instance, us-west-2, 2026-12-30. describe-db-instances
	// returns DbInstancePort 0 and the listening port on the endpoint.
	assert.Equal(t, int32(8182), *neptuneInstancePort(neptune_types.DBInstance{
		DbInstancePort: aws.Int32(0),
		Endpoint:       &neptune_types.Endpoint{Port: aws.Int32(8182)},
	}))
	// Synthetic: an instance still being created has no endpoint; no target showed this.
	assert.Nil(t, neptuneInstancePort(neptune_types.DBInstance{DbInstancePort: aws.Int32(0)}))
	assert.Equal(t, int32(8183), *neptuneInstancePort(neptune_types.DBInstance{DbInstancePort: aws.Int32(8183)}))
}
