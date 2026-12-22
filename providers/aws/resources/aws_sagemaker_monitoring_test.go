// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/sagemaker"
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
