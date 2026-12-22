// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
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
