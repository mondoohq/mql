// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ebtypes "github.com/aws/aws-sdk-go-v2/service/elasticbeanstalk/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestElasticbeanstalkEnvironmentFromArn(t *testing.T) {
	// Synthetic: covers the ARN shapes the init accepts and rejects.
	region, app, env, err := elasticbeanstalkEnvironmentFromArn("arn:aws-us-gov:elasticbeanstalk:us-gov-west-1:123456789012:environment/My App/my-env")
	require.NoError(t, err)
	assert.Equal(t, "us-gov-west-1", region)
	assert.Equal(t, "My App", app)
	assert.Equal(t, "my-env", env)

	for _, bad := range []string{
		"not-an-arn",
		"arn:aws:elasticbeanstalk:us-east-1:123456789012:application/My App",
		"arn:aws:elasticbeanstalk:us-east-1:123456789012:applicationversion/My App/v1",
		"arn:aws:elasticbeanstalk:us-east-1:123456789012:environment/My App/",
		"arn:aws:elasticbeanstalk:us-east-1:123456789012:environment/my-env",
		"arn:aws:elasticbeanstalk::123456789012:environment/My App/my-env",
		"arn:aws:ecs:us-east-1:123456789012:environment/My App/my-env",
	} {
		_, _, _, err := elasticbeanstalkEnvironmentFromArn(bad)
		assert.Error(t, err, bad)
	}
}

func TestElasticbeanstalkReusedEnvironmentName(t *testing.T) {
	// Measured: us-east-2, 2026-12-28. DescribeEnvironments listed a terminated
	// environment beside a Ready one with the same name and ARN; ids and names replaced.
	const envArn = "arn:aws:elasticbeanstalk:us-east-1:123456789012:environment/app/web"
	gone := ebtypes.EnvironmentDescription{EnvironmentArn: aws.String(envArn), EnvironmentId: aws.String("e-old"), Status: ebtypes.EnvironmentStatusTerminated}
	live := ebtypes.EnvironmentDescription{EnvironmentArn: aws.String(envArn), EnvironmentId: aws.String("e-new"), Status: ebtypes.EnvironmentStatusReady}
	other := ebtypes.EnvironmentDescription{EnvironmentArn: aws.String(envArn + "2"), EnvironmentId: aws.String("e-other"), Status: ebtypes.EnvironmentStatusReady}

	// the init looks the live environment up under its plain ARN
	assert.Equal(t, envArn, elasticbeanstalkEnvironmentCacheId(live))
	assert.NotEqual(t, envArn, elasticbeanstalkEnvironmentCacheId(gone))

	for _, order := range [][]ebtypes.EnvironmentDescription{{other, gone, live}, {live, gone, other}} {
		env, found := findElasticbeanstalkEnvironment(order, envArn)
		require.True(t, found)
		assert.Equal(t, "e-new", aws.ToString(env.EnvironmentId))
	}

	env, found := findElasticbeanstalkEnvironment([]ebtypes.EnvironmentDescription{gone}, envArn)
	require.True(t, found)
	assert.Equal(t, "e-old", aws.ToString(env.EnvironmentId))

	_, found = findElasticbeanstalkEnvironment([]ebtypes.EnvironmentDescription{other}, envArn)
	assert.False(t, found)
}

func TestElasticbeanstalkEnvironmentIsDiscoverable(t *testing.T) {
	// Synthetic: statuses from the EnvironmentStatus enum.
	for status, want := range map[string]bool{"Ready": true, "Launching": true, "Updating": true, "Terminating": false, "Terminated": false} {
		assert.Equal(t, want, elasticbeanstalkEnvironmentIsDiscoverable(status), status)
	}
}
