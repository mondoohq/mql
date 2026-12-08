// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// Synthetic: a subscription with three resources, one per tag value; no target
// showed this.
func subscriptionWithResources(t *testing.T, runtime *plugin.Runtime) (sub *mqlAzureSubscription, a, b, c any) {
	t.Helper()
	newResource := func(name, tag string) any {
		res, err := CreateResource(runtime, ResourceAzureSubscriptionResource, map[string]*llx.RawData{
			"id":   llx.StringData("/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Web/sites/" + name),
			"tags": llx.MapData(map[string]any{"name": tag}, types.String),
		})
		require.NoError(t, err)
		return res
	}
	a, b, c = newResource("a", "a"), newResource("b", "b"), newResource("c", "c")

	subRes, err := CreateResource(runtime, ResourceAzureSubscription, map[string]*llx.RawData{
		"__id":           llx.StringData("/subscriptions/sub-1"),
		"subscriptionId": llx.StringData("sub-1"),
	})
	require.NoError(t, err)
	sub = subRes.(*mqlAzureSubscription)
	sub.Resources = plugin.TValue[[]any]{Data: keepTagMatches(runtime, []any{a, b, c}), State: plugin.StateIsSet}
	return sub, a, b, c
}

func TestResourcesWithTagFilteredOut(t *testing.T) {
	t.Run("the tag filter narrows the list but not the lookup", func(t *testing.T) {
		runtime := runtimeWithTagFilters(t, map[string]string{"name": "a"}, nil)
		sub, a, b, c := subscriptionWithResources(t, runtime)
		require.Equal(t, []any{a}, sub.Resources.Data)

		all, err := resourcesWithTagFilteredOut(sub)
		require.NoError(t, err)
		assert.Equal(t, []any{a, b, c}, all, "kept entries first, then the filtered-out ones by id")
	})

	t.Run("without a tag filter the list is returned as is", func(t *testing.T) {
		runtime := runtimeWithTagFilters(t, nil, nil)
		sub, a, b, c := subscriptionWithResources(t, runtime)

		all, err := resourcesWithTagFilteredOut(sub)
		require.NoError(t, err)
		assert.Equal(t, []any{a, b, c}, all)
	})
}
