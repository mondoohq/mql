// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/lightsail"
	lightsail_types "github.com/aws/aws-sdk-go-v2/service/lightsail/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

func TestLightsailStaticIps(t *testing.T) {
	// Measured: one address that was free, then attached to an instance, eu-west-3, 2026-12-29.
	// Synthetic: two pages, and the names.
	rt := testRuntime()
	rt.Connection = stubAwsConn(t, func(params any) (any, error) {
		switch in := params.(type) {
		case *ec2.DescribeRegionsInput:
			return &ec2.DescribeRegionsOutput{Regions: []ec2types.Region{{RegionName: aws.String("us-east-1")}}}, nil
		case *lightsail.GetStaticIpsInput:
			if in.PageToken == nil {
				return &lightsail.GetStaticIpsOutput{NextPageToken: aws.String("next"), StaticIps: []lightsail_types.StaticIp{
					{Arn: aws.String("arn:1"), IpAddress: aws.String("192.0.2.1"), IsAttached: aws.Bool(true), AttachedTo: aws.String("web")},
				}}, nil
			}
			return &lightsail.GetStaticIpsOutput{StaticIps: []lightsail_types.StaticIp{{Arn: aws.String("arn:2"), IsAttached: aws.Bool(false)}}}, nil
		}
		return nil, fmt.Errorf("unexpected call %T", params)
	})
	got := (&mqlAwsLightsail{MqlRuntime: rt}).GetStaticIps()
	require.NoError(t, got.Error)
	require.Len(t, got.Data, 2)
	attached, free := got.Data[0].(*mqlAwsLightsailStaticIp), got.Data[1].(*mqlAwsLightsailStaticIp)
	assert.Equal(t, "192.0.2.1", attached.IpAddress.Data)
	assert.True(t, attached.IsAttached.Data)
	assert.Equal(t, "web", attached.cacheInstanceName)
	assert.False(t, free.IsAttached.Data)
	assert.True(t, free.GetAttachedTo().IsNull())
}
