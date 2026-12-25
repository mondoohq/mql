// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	ddtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// A current-version global table spans the anchor replica's region plus the
// regions its DescribeTable lists as replicas.
func TestDynamodbGlobaltableReplicaRegions(t *testing.T) {
	gt := &mqlAwsDynamodbGlobaltable{}
	gt.replica = &mqlAwsDynamodbTable{
		Region:         plugin.TValue[string]{Data: "us-west-2", State: plugin.StateIsSet},
		ReplicaRegions: plugin.TValue[[]any]{Data: []any{"us-east-2", "eu-west-1", "us-west-2"}, State: plugin.StateIsSet},
	}
	assert.Equal(t, []string{"eu-west-1", "us-east-2", "us-west-2"}, gt.replicaRegions())
}

// DescribeGlobalTableSettings does not know current-version global tables, so
// replicaSettings is built from each replica's DescribeTable with the legacy keys.
func TestCurrentVersionReplicaSetting(t *testing.T) {
	setting, err := currentVersionReplicaSetting("us-east-2", &ddtypes.TableDescription{
		TableStatus:        ddtypes.TableStatusActive,
		BillingModeSummary: &ddtypes.BillingModeSummary{BillingMode: ddtypes.BillingModePayPerRequest},
		ProvisionedThroughput: &ddtypes.ProvisionedThroughputDescription{
			ReadCapacityUnits:  aws.Int64(0),
			WriteCapacityUnits: aws.Int64(0),
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "us-east-2", setting["RegionName"])
	assert.Equal(t, "ACTIVE", setting["ReplicaStatus"])
	assert.Equal(t, "PAY_PER_REQUEST", setting["ReplicaBillingModeSummary"].(map[string]any)["BillingMode"])
	assert.Contains(t, setting, "ReplicaProvisionedReadCapacityUnits")
	assert.Contains(t, setting, "ReplicaProvisionedWriteCapacityUnits")
}

// Synthetic: a refused DescribeScalableTargets does not say the table has no
// auto scaling.
func TestDynamodbTableAutoScalingRefused(t *testing.T) {
	testRefusedRead(t, "application-autoscaling:DescribeScalableTargets", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[bool] {
		table := &mqlAwsDynamodbTable{MqlRuntime: rt, Region: setString("us-east-1"), Name: setString("orders")}
		return table.GetAutoScalingEnabled()
	})
}

func TestDynamodbTableResourcePolicy(t *testing.T) {
	table := func(rt *plugin.Runtime) *mqlAwsDynamodbTable {
		return &mqlAwsDynamodbTable{MqlRuntime: rt, Region: setString("us-east-1"), Arn: setString("arn:aws:dynamodb:us-east-1:123456789012:table/orders")}
	}
	answer := func(t *testing.T, out *dynamodb.GetResourcePolicyOutput, err error) *plugin.Runtime {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			in, ok := params.(*dynamodb.GetResourcePolicyInput)
			if !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			assert.Equal(t, "arn:aws:dynamodb:us-east-1:123456789012:table/orders", aws.ToString(in.ResourceArn))
			return out, err
		})
		return rt
	}

	// Synthetic: a policy with one cross-account statement.
	t.Run("policy", func(t *testing.T) {
		doc := `{"Version":"2012-10-17","Statement":[{"Sid":"Read","Effect":"Allow","Principal":{"AWS":"arn:aws:iam::210987654321:root"},"Action":"dynamodb:GetItem","Resource":"*"}]}`
		tbl := table(answer(t, &dynamodb.GetResourcePolicyOutput{Policy: &doc}, nil))
		assert.Equal(t, doc, tbl.GetResourcePolicy().Data)
		statements := tbl.GetPolicyStatements()
		require.NoError(t, statements.Error)
		require.Len(t, statements.Data, 1)
		assert.Equal(t, "Read", statements.Data[0].(*mqlAwsIamPolicyStatement).Sid.Data)
	})

	// Synthetic: PolicyNotFoundException is the documented answer without a policy.
	t.Run("no policy", func(t *testing.T) {
		tbl := table(answer(t, nil, &ddtypes.PolicyNotFoundException{}))
		policy := tbl.GetResourcePolicy()
		require.NoError(t, policy.Error)
		assert.False(t, policy.IsNull())
		assert.Empty(t, policy.Data)
		statements := tbl.GetPolicyStatements()
		require.NoError(t, statements.Error)
		assert.False(t, statements.IsNull())
		assert.Empty(t, statements.Data)
	})

	// Synthetic: a missing table does not say it has no policy.
	t.Run("missing table", func(t *testing.T) {
		assert.Error(t, table(answer(t, nil, awsAPIErr(400, "ResourceNotFoundException", "no table"))).GetResourcePolicy().Error)
	})

	t.Run("refused", func(t *testing.T) {
		testRefusedRead(t, "dynamodb:GetResourcePolicy", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[string] {
			return table(rt).GetResourcePolicy()
		})
		testRefusedRead(t, "dynamodb:GetResourcePolicy", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
			return table(rt).GetPolicyStatements()
		})
	})
}
