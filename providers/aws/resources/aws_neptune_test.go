// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	neptune_types "github.com/aws/aws-sdk-go-v2/service/neptune/types"
	"github.com/stretchr/testify/assert"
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
