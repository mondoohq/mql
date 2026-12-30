// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/types"
)

// A field that asks the host for the resources pointing at it reaches the
// host as that request, with null data for a host that predates it, and the
// provider keeps answering it the same way.
func TestRelatedSources(t *testing.T) {
	var states TValue[[]any]
	calls := 0
	compute := func() ([]any, error) {
		calls++
		return RelatedSources(&states, "terraform.state")
	}

	got := GetOrCompute(&states, compute)
	require.True(t, got.IsSet())
	require.True(t, got.IsNull())
	require.Error(t, got.Error, "code in the provider that reads the field cannot know the answer")

	res := got.ToDataRes(types.Array(types.Resource("terraform.state")))
	assert.Equal(t, "terraform.state", res.RelatedSources)
	assert.Empty(t, res.Error)
	require.NotNil(t, res.Data)
	assert.Nil(t, res.Data.RawData().Value, "null for a host that predates it")

	GetOrCompute(&states, compute)
	assert.Equal(t, 1, calls, "kept like any other field value")
}
