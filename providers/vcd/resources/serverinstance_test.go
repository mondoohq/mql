// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmware/go-vcloud-director/v3/types/v56"
)

func TestServerInstanceFlags(t *testing.T) {
	runtime := newTestRuntime()

	// Synthetic: an enabled vCenter of an unsupported version, and the reverse.
	enabled, err := newMqlVcdServerInstance(runtime, &types.QueryResultVirtualCenterRecordType{UUID: "1", Name: "vc", IsEnabled: true})
	require.NoError(t, err)
	assert.True(t, enabled.(*mqlVcdServerInstance).IsEnabled.Data)
	assert.False(t, enabled.(*mqlVcdServerInstance).IsSupported.Data)

	supported, err := newMqlVcdServerInstance(runtime, &types.QueryResultVirtualCenterRecordType{UUID: "2", Name: "vc", IsSupported: true})
	require.NoError(t, err)
	assert.False(t, supported.(*mqlVcdServerInstance).IsEnabled.Data)
	assert.True(t, supported.(*mqlVcdServerInstance).IsSupported.Data)
}
