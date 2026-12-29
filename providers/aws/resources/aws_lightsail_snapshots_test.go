// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	lightsail_types "github.com/aws/aws-sdk-go-v2/service/lightsail/types"
	"github.com/stretchr/testify/assert"
)

func TestLightsailSnapshotArgs(t *testing.T) {
	// Synthetic: a finished disk snapshot, and an instance snapshot still being created; no target showed this.
	disk := lightsailDiskSnapshotArgs("us-east-1", lightsail_types.DiskSnapshot{
		State: lightsail_types.DiskSnapshotStateCompleted, SizeInGb: aws.Int32(8), FullSnapshotSizeInBytes: aws.Int64(5_000_000_000),
		FromDiskName: aws.String("data"), IsFromAutoSnapshot: aws.Bool(true),
	})
	assert.Equal(t, "completed", disk["state"].Value)
	assert.Equal(t, int64(8), disk["sizeInGb"].Value)
	assert.Equal(t, int64(5_000_000_000), disk["fullSizeBytes"].Value)
	assert.Equal(t, true, disk["fromAutoSnapshot"].Value)
	assert.Equal(t, "data", disk["sourceDiskName"].Value)
	assert.Nil(t, disk["sourceInstanceName"].Value)

	instance := lightsailInstanceSnapshotArgs("us-east-1", lightsail_types.InstanceSnapshot{
		State: lightsail_types.InstanceSnapshotStatePending, FromInstanceName: aws.String("web"), FromBlueprintId: aws.String("debian_12"),
	})
	assert.Equal(t, "pending", instance["state"].Value)
	assert.Nil(t, instance["fullSizeBytes"].Value, "the size is unknown until the snapshot is done, not zero")
	assert.Equal(t, "web", instance["sourceInstanceName"].Value)
	assert.Equal(t, "debian_12", instance["blueprintId"].Value)
}
