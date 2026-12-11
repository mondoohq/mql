// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	dsqltypes "github.com/aws/aws-sdk-go-v2/service/dsql/types"
	"github.com/stretchr/testify/assert"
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
