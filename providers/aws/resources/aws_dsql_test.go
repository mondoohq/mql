// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dsql"
	dsqltypes "github.com/aws/aws-sdk-go-v2/service/dsql/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDsqlClusterStatusReason(t *testing.T) {
	// Synthetic: a cluster that is not FAILED reports no reason; no target showed this.
	assert.Equal(t, "", dsqlClusterStatusReason(nil))
	// Synthetic: a restore that failed on the source key; no target showed this.
	assert.Equal(t, "SOURCE_CMK_INACCESSIBLE", dsqlClusterStatusReason(&dsqltypes.ClusterStatusReason{
		Error: dsqltypes.ClusterStatusReasonCodeSourceCmkInaccessible,
	}))
}

func TestDsqlSourceClusterArn(t *testing.T) {
	// Synthetic: a cluster created empty; no target showed this.
	assert.Equal(t, "", dsqlSourceClusterArn(nil))
	// Synthetic: a cluster restored to a point in time of another cluster; no target showed this.
	src := "arn:aws:dsql:us-east-1:123456789012:cluster/abcdefghijklmnopqrst"
	assert.Equal(t, src, dsqlSourceClusterArn(&dsqltypes.ClusterSourceDetailsMemberPointInTime{
		Value: dsqltypes.PointInTimeSourceDetails{SourceClusterArn: aws.String(src)},
	}))
	assert.Equal(t, "", dsqlSourceClusterArn(&dsqltypes.ClusterSourceDetailsMemberPointInTime{}))
}

func TestDsqlClusterVersionsAndDeletion(t *testing.T) {
	// Synthetic: an ephemeral cluster in the middle of an upgrade, and a plain one; no target showed this.
	deletion := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	cluster := func(out *dsql.GetClusterOutput) *mqlAwsDsqlCluster {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(any) (any, error) { return out, nil })
		return &mqlAwsDsqlCluster{MqlRuntime: rt, Arn: setString("arn:c1"), Region: setString("us-east-1"), Identifier: setString("c1")}
	}

	ephemeral := cluster(&dsql.GetClusterOutput{
		Ephemeral:   &dsqltypes.EphemeralDetails{ClusterWillBeDeletedAt: &deletion},
		EarlyAccess: []string{"feature-a"},
		Versions: []dsqltypes.VersionEntryResponse{
			{Version: aws.String("MVR.2026.1"), Action: dsqltypes.VersionActionDrain, Status: dsqltypes.VersionStatusFailed, StatusReason: aws.String("peer unreachable")},
			{Version: aws.String("MVR.2026.2"), Action: dsqltypes.VersionActionDefault, Status: dsqltypes.VersionStatusComplete},
		},
	})
	assert.Equal(t, &deletion, ephemeral.GetScheduledDeletionAt().Data)
	assert.Equal(t, []any{"feature-a"}, ephemeral.GetEarlyAccessFeatures().Data)
	versions := ephemeral.GetVersions()
	require.NoError(t, versions.Error)
	require.Len(t, versions.Data, 2)
	old, current := versions.Data[0].(*mqlAwsDsqlClusterVersion), versions.Data[1].(*mqlAwsDsqlClusterVersion)
	assert.Equal(t, "DRAIN", old.Action.Data)
	assert.Equal(t, "peer unreachable", old.StatusReason.Data)
	assert.Equal(t, "MVR.2026.2", current.Version.Data)
	assert.True(t, current.StatusReason.IsNull())

	plain := cluster(&dsql.GetClusterOutput{})
	assert.True(t, plain.GetScheduledDeletionAt().IsNull())
	assert.Empty(t, plain.GetVersions().Data)
}
