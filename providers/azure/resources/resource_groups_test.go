// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	azureres "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armresources/v4"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// resourceListClient answers the filtered resource list with filtered and the
// unfiltered one, the probe, with probe.
func resourceListClient(t *testing.T, filtered, probe func(http.ResponseWriter)) *azureres.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("$filter") != "" {
			filtered(w)
			return
		}
		assert.Equal(t, "1", r.URL.Query().Get("$top"))
		probe(w)
	}))
	t.Cleanup(srv.Close)
	client, err := azureres.NewClient("s", staticToken{}, &arm.ClientOptions{
		ClientOptions: policy.ClientOptions{
			Cloud: cloud.Configuration{
				Services: map[cloud.ServiceName]cloud.ServiceConfiguration{
					cloud.ResourceManager: {Endpoint: srv.URL, Audience: "https://management.azure.com"},
				},
			},
			Transport:                       srv.Client(),
			Retry:                           policy.RetryOptions{MaxRetries: -1},
			InsecureAllowCredentialWithHTTP: true,
		},
	})
	require.NoError(t, err)
	return client
}

func body(s string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) { _, _ = w.Write([]byte(s)) }
}

// Synthetic: the shape is the one ARM's resource list returns.
func TestResourceGroupsByType(t *testing.T) {
	const empty = `{"value":[]}`
	const oneVM = `{"value":[{"id":"/subscriptions/s/resourceGroups/other/providers/Microsoft.Compute/virtualMachines/vm","type":"Microsoft.Compute/virtualMachines"}]}`
	find := func(filtered, probe func(http.ResponseWriter)) (map[string][]string, error) {
		return resourceGroupsByType(context.Background(), resourceListClient(t, filtered, probe),
			virtualNetworkGatewayType, localNetworkGatewayType)
	}

	t.Run("each group once per type, whatever the casing", func(t *testing.T) {
		groups, err := find(body(`{"value":[
			{"id":"/subscriptions/s/resourceGroups/hub/providers/Microsoft.Network/virtualNetworkGateways/a","type":"Microsoft.Network/virtualNetworkGateways"},
			{"id":"/subscriptions/s/resourceGroups/HUB/providers/Microsoft.Network/virtualNetworkGateways/b","type":"microsoft.network/virtualnetworkgateways"},
			{"id":"/subscriptions/s/resourceGroups/spoke/providers/Microsoft.Network/virtualNetworkGateways/c","type":"Microsoft.Network/virtualNetworkGateways"},
			{"id":"/subscriptions/s/resourceGroups/hub/providers/Microsoft.Network/localNetworkGateways/d","type":"Microsoft.Network/localNetworkGateways"}
		]}`), body(empty))
		require.NoError(t, err)
		assert.Equal(t, map[string][]string{
			"microsoft.network/virtualnetworkgateways": {"hub", "spoke"},
			"microsoft.network/localnetworkgateways":   {"hub"},
		}, groups)
	})

	t.Run("no gateways in a subscription the caller can read", func(t *testing.T) {
		groups, err := find(body(empty), body(oneVM))
		require.NoError(t, err)
		assert.NotNil(t, groups, "nil would send the caller to every resource group")
		assert.Empty(t, groups)
	})

	// ARM filters a denied list to an empty page, so nothing at all is no
	// proof that there are no gateways.
	t.Run("nothing readable is an error", func(t *testing.T) {
		groups, err := find(body(empty), body(empty))
		require.Error(t, err)
		assert.Nil(t, groups)
	})

	t.Run("a refused list is an error", func(t *testing.T) {
		groups, err := find(func(w http.ResponseWriter) { w.WriteHeader(http.StatusForbidden) }, body(oneVM))
		require.Error(t, err)
		assert.Nil(t, groups)
	})
}

func TestListByResourceGroup(t *testing.T) {
	t.Run("keeps the order of the groups", func(t *testing.T) {
		got, err := listByResourceGroup([]string{"slow", "none", "fast"}, func(group string) ([]string, error) {
			switch group {
			case "slow":
				time.Sleep(20 * time.Millisecond)
				return []string{"slow-1", "slow-2"}, nil
			case "none":
				return nil, nil
			}
			return []string{group + "-1"}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"slow-1", "slow-2", "fast-1"}, got)
	})

	t.Run("one failed group fails the list", func(t *testing.T) {
		boom := errors.New("boom")
		got, err := listByResourceGroup([]string{"a", "b"}, func(group string) ([]string, error) {
			if group == "b" {
				return nil, boom
			}
			return []string{group}, nil
		})
		require.ErrorIs(t, err, boom)
		assert.Nil(t, got)
	})

	t.Run("stays within the limit", func(t *testing.T) {
		var running, peak atomic.Int32
		_, err := listByResourceGroup(make([]string, 60), func(string) ([]string, error) {
			n := running.Add(1)
			defer running.Add(-1)
			for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
			}
			time.Sleep(2 * time.Millisecond)
			return nil, nil
		})
		require.NoError(t, err)
		assert.LessOrEqual(t, peak.Load(), int32(10))
		assert.Greater(t, peak.Load(), int32(1))
	})
}

// Synthetic: a panic while listing one group reaches the goroutine that serves
// the request, the only one the plugin recovers in.
func TestListByResourceGroupPanicsInTheCaller(t *testing.T) {
	assert.PanicsWithValue(t, "nil pointer", func() {
		_, _ = listByResourceGroup([]string{"a", "b"}, func(group string) ([]int, error) {
			if group == "b" {
				panic("nil pointer")
			}
			return nil, nil
		})
	})
}
