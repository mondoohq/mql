// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	daxtypes "github.com/aws/aws-sdk-go-v2/service/dax/types"
	"github.com/stretchr/testify/assert"
)

func TestDaxAvailabilityZones(t *testing.T) {
	// Synthetic: three nodes in two zones and one that is still being created; no target showed this.
	assert.Equal(t, []any{"us-east-1a", "us-east-1b"}, daxAvailabilityZones([]daxtypes.Node{
		{AvailabilityZone: aws.String("us-east-1a")},
		{AvailabilityZone: aws.String("us-east-1b")},
		{AvailabilityZone: aws.String("us-east-1a")},
		{},
	}))
	assert.Equal(t, []any{}, daxAvailabilityZones(nil))
}
