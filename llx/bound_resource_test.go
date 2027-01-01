// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package llx

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// boundRuntime stands for a runtime a resource can be bound to; only its
// identity matters here.
type boundRuntime struct{ Runtime }

// A field read on another asset's runtime answers with resources of that
// asset, and they stay there. A resource that runtime already bound to yet
// another asset, such as one a relationship of that asset points at, keeps
// its binding.
func TestBindResourceValues(t *testing.T) {
	foreign := &boundRuntime{}
	further := &boundRuntime{}

	local := &MockResource{Name: "terraform.rootModule", ID: "terraform.rootModule/live/prod"}
	elsewhere := BindResource(&MockResource{Name: "terraform.state", ID: "terraform.state"}, further)

	got := bindResourceValues([]any{local, elsewhere, "x"}, foreign).([]any)
	require.Len(t, got, 3)

	b, ok := got[0].(RuntimeBoundResource)
	require.True(t, ok)
	assert.Same(t, foreign, b.MqlRuntime())

	b, ok = got[1].(RuntimeBoundResource)
	require.True(t, ok)
	assert.Same(t, further, b.MqlRuntime(), "a binding the foreign runtime made is kept")

	assert.Equal(t, "x", got[2])
}
