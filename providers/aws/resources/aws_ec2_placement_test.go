// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/assert"
)

func TestCapacityReservationExtraArgs(t *testing.T) {
	t.Run("capacity block", func(t *testing.T) {
		// Synthetic: a Capacity Block for ML shaped after the API reference;
		// no reservation existed in the test account.
		start := time.Date(2026, 12, 10, 11, 30, 0, 0, time.UTC)
		end := start.Add(24 * time.Hour)
		cr := ec2types.CapacityReservation{
			ReservationType:    ec2types.CapacityReservationTypeCapacityBlock,
			StartDate:          &start,
			EndDate:            &end,
			CapacityBlockId:    aws.String("cb-0123456789abcdef0"),
			AvailabilityZoneId: aws.String("use1-az2"),
			OwnerId:            aws.String("111122223333"),
			CapacityAllocations: []ec2types.CapacityAllocation{
				{AllocationType: ec2types.AllocationTypeUsed, Count: aws.Int32(2)},
				{AllocationType: ec2types.AllocationTypeFuture, Count: aws.Int32(1)},
				{AllocationType: ec2types.AllocationTypeUsed, Count: aws.Int32(3)},
				{Count: aws.Int32(9)},
			},
		}
		args := capacityReservationExtraArgs(cr)
		assert.Equal(t, "capacity-block", args["reservationType"].Value)
		assert.Equal(t, &start, args["startDate"].Value)
		assert.Equal(t, &end, args["endDate"].Value)
		assert.Equal(t, "cb-0123456789abcdef0", args["capacityBlockId"].Value)
		assert.Equal(t, "use1-az2", args["availabilityZoneId"].Value)
		assert.Equal(t, map[string]any{"used": int64(5), "future": int64(1)}, args["capacityAllocations"].Value)
		assert.Nil(t, args["capacityReservationFleetId"].Value)
		assert.Nil(t, args["commitmentInstanceCount"].Value)
		assert.Nil(t, args["interruptionType"].Value)
		assert.Nil(t, args["interruptibleAllocationStatus"].Value)
	})

	t.Run("default reservation without optional records", func(t *testing.T) {
		// Synthetic: an open-ended On-Demand Capacity Reservation.
		args := capacityReservationExtraArgs(ec2types.CapacityReservation{ReservationType: ec2types.CapacityReservationTypeDefault})
		assert.Equal(t, "default", args["reservationType"].Value)
		assert.Nil(t, args["endDate"].Value)
		assert.Nil(t, args["deliveryPreference"].Value)
		assert.Nil(t, args["interruptible"].Value)
		assert.Nil(t, args["outpostArn"].Value)
		assert.Nil(t, args["unusedReservationBillingOwnerId"].Value)
		assert.Equal(t, map[string]any{}, args["capacityAllocations"].Value)
	})

	t.Run("fleet, commitment and interruptible capacity", func(t *testing.T) {
		// Synthetic: every optional record set.
		commitEnd := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
		cr := ec2types.CapacityReservation{
			CapacityReservationFleetId:      aws.String("crf-0123456789abcdef0"),
			OutpostArn:                      aws.String("arn:aws:outposts:us-east-1:111122223333:outpost/op-0123456789abcdef0"),
			UnusedReservationBillingOwnerId: aws.String("444455556666"),
			DeliveryPreference:              ec2types.CapacityReservationDeliveryPreferenceIncremental,
			Interruptible:                   aws.Bool(true),
			CommitmentInfo: &ec2types.CapacityReservationCommitmentInfo{
				CommittedInstanceCount: aws.Int32(4),
				CommitmentEndDate:      &commitEnd,
			},
			InterruptionInfo: &ec2types.InterruptionInfo{InterruptionType: ec2types.InterruptionTypeAdhoc},
			InterruptibleCapacityAllocation: &ec2types.InterruptibleCapacityAllocation{
				InstanceCount:       aws.Int32(2),
				TargetInstanceCount: aws.Int32(3),
				Status:              ec2types.InterruptibleCapacityReservationAllocationStatusActive,
			},
		}
		args := capacityReservationExtraArgs(cr)
		assert.Equal(t, "crf-0123456789abcdef0", args["capacityReservationFleetId"].Value)
		assert.Equal(t, "444455556666", args["unusedReservationBillingOwnerId"].Value)
		assert.Equal(t, "incremental", args["deliveryPreference"].Value)
		assert.Equal(t, true, args["interruptible"].Value)
		assert.Equal(t, int64(4), args["commitmentInstanceCount"].Value)
		assert.Equal(t, &commitEnd, args["commitmentEndDate"].Value)
		assert.Equal(t, "adhoc", args["interruptionType"].Value)
		assert.Equal(t, int64(2), args["interruptibleAllocationInstanceCount"].Value)
		assert.Equal(t, int64(3), args["interruptibleAllocationTargetInstanceCount"].Value)
		assert.Equal(t, "active", args["interruptibleAllocationStatus"].Value)
	})
}

func TestPlacementGroupLocation(t *testing.T) {
	// Synthetic: ARN shapes from the EC2 API reference.
	region, ok := placementGroupLocation("arn:aws:ec2:us-east-1:111122223333:placement-group/ml-cluster")
	assert.True(t, ok)
	assert.Equal(t, "us-east-1", region)

	for _, bad := range []string{"", "ml-cluster", "arn:aws:ec2:us-east-1:111122223333:instance/i-0123", "arn:aws:ec2::111122223333:placement-group/x"} {
		_, ok := placementGroupLocation(bad)
		assert.False(t, ok, bad)
	}
}
