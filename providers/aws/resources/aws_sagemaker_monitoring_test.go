// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sagemaker"
	sagemakerTypes "github.com/aws/aws-sdk-go-v2/service/sagemaker/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSagemakerEndpointConfigNetworkIsolation(t *testing.T) {
	read := func(isolated *bool) (null, value bool) {
		cfg := &mqlAwsSagemakerEndpointConfig{}
		cfg.fetched = true
		cfg.cacheDescribe = &sagemaker.DescribeEndpointConfigOutput{EnableNetworkIsolation: isolated}
		got := cfg.GetEnableNetworkIsolation()
		require.NoError(t, got.Error)
		return got.IsNull(), got.Data
	}
	// Synthetic: unset, off and on.
	null, _ := read(nil)
	assert.True(t, null, "an endpoint configuration that does not set it is not one that turns it off")
	null, value := read(new(false))
	assert.False(t, null)
	assert.False(t, value)
	null, value = read(new(true))
	assert.False(t, null)
	assert.True(t, value)
}

func TestSagemakerEndpointConfigVariantSsmAccess(t *testing.T) {
	// Synthetic: SSM access unset, off and on.
	variants, err := sagemakerBuildEndpointConfigProductionVariants(testRuntime(), "arn:aws:sagemaker:us-east-1:123456789012:endpoint-config/ranker", []sagemakerTypes.ProductionVariant{
		{VariantName: aws.String("unset")},
		{VariantName: aws.String("off"), EnableSSMAccess: aws.Bool(false)},
		{VariantName: aws.String("on"), EnableSSMAccess: aws.Bool(true)},
	})
	require.NoError(t, err)
	require.Len(t, variants, 3)
	for i, want := range []bool{false, false, true} {
		got := variants[i].(*mqlAwsSagemakerEndpointConfigProductionVariant).SsmAccessEnabled
		assert.False(t, got.IsNull())
		assert.Equal(t, want, got.Data)
	}
}
