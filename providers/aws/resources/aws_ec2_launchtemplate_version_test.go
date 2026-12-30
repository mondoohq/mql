// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeUserData(t *testing.T) {
	// Measured: version 2 of a launch template in eu-west-3, 2026-12-29.
	got, err := decodeUserData(aws.String("IyEvYmluL2Jhc2gKZWNobyB2ZXJzaW9uIHR3bwo="))
	require.NoError(t, err)
	assert.Equal(t, "#!/bin/bash\necho version two\n", got)

	// Synthetic: absent and malformed user data.
	got, err = decodeUserData(nil)
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = decodeUserData(aws.String("not base64!"))
	assert.Error(t, err)
}

func TestLaunchTemplateAssociatesPublicIp(t *testing.T) {
	ni := func(v *bool) ec2types.LaunchTemplateInstanceNetworkInterfaceSpecification {
		return ec2types.LaunchTemplateInstanceNetworkInterfaceSpecification{AssociatePublicIpAddress: v}
	}
	type interfaces = []ec2types.LaunchTemplateInstanceNetworkInterfaceSpecification
	// Synthetic: one interface that assigns an address is enough, whatever the
	// order. Without the setting the subnet decides, so there is no answer.
	assert.Equal(t, aws.Bool(true), launchTemplateAssociatesPublicIp(interfaces{ni(aws.Bool(false)), ni(aws.Bool(true))}))
	assert.Equal(t, aws.Bool(true), launchTemplateAssociatesPublicIp(interfaces{ni(aws.Bool(true)), ni(aws.Bool(false))}))
	assert.Equal(t, aws.Bool(false), launchTemplateAssociatesPublicIp(interfaces{ni(nil), ni(aws.Bool(false)), ni(nil)}))
	assert.Nil(t, launchTemplateAssociatesPublicIp(interfaces{ni(nil)}))
	assert.Nil(t, launchTemplateAssociatesPublicIp(nil))
}
