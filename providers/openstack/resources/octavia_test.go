// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/listeners"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/loadbalancers"
	"github.com/gophercloud/gophercloud/v2/openstack/loadbalancer/v2/pools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestBarbicanRefIsContainer(t *testing.T) {
	tests := []struct {
		name string
		ref  string
		want bool
	}{
		{"empty", "", false},
		{"container ref", "https://barbican.example/v1/containers/abc", true},
		{"secret ref", "https://barbican.example/v1/secrets/abc", false},
		{"order ref", "https://barbican.example/v1/orders/abc", false},
		{"container in path segment", "https://example/v1/containers/uuid", true},
		{"malformed ref", "not-a-barbican-ref", false},
		{"bare uuid", "8a2f0e3c-1d4b-4f2a-9c11-0b7c2e5d6f31", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, barbicanRefIsContainer(tt.ref))
		})
	}
}

func TestBarbicanRefIsSecret(t *testing.T) {
	tests := []struct {
		name string
		ref  string
		want bool
	}{
		{"empty", "", false},
		{"secret ref", "https://barbican.example/v1/secrets/abc", true},
		{"container ref", "https://barbican.example/v1/containers/abc", false},
		{"order ref", "https://barbican.example/v1/orders/abc", false},
		{"malformed ref", "not-a-barbican-ref", false},
		{"bare uuid", "8a2f0e3c-1d4b-4f2a-9c11-0b7c2e5d6f31", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, barbicanRefIsSecret(tt.ref))
		})
	}
}

// A ref resolves to at most one of the two Barbican resource kinds; a ref that
// matches neither shape stays unresolved rather than being guessed at.
func TestBarbicanRefKindsAreExclusive(t *testing.T) {
	refs := []string{
		"",
		"https://barbican.example/v1/secrets/abc",
		"https://barbican.example/v1/containers/abc",
		"https://barbican.example/v1/orders/abc",
		"not-a-barbican-ref",
		"https://barbican.example/v1/secrets/",
	}
	for _, ref := range refs {
		t.Run(ref, func(t *testing.T) {
			assert.False(t, barbicanRefIsSecret(ref) && barbicanRefIsContainer(ref))
		})
	}
}

func TestListenerIDsFromLB(t *testing.T) {
	t.Run("nil returns empty slice", func(t *testing.T) {
		assert.Empty(t, listenerIDsFromLB(nil))
	})
	t.Run("non-empty IDs are kept, empties skipped", func(t *testing.T) {
		got := listenerIDsFromLB([]listeners.Listener{
			{ID: "l-1"},
			{ID: ""},
			{ID: "l-2"},
		})
		assert.Equal(t, []string{"l-1", "l-2"}, got)
	})
}

func TestPoolIDsFromLB(t *testing.T) {
	t.Run("nil returns empty slice", func(t *testing.T) {
		assert.Empty(t, poolIDsFromLB(nil))
	})
	t.Run("non-empty IDs are kept, empties skipped", func(t *testing.T) {
		got := poolIDsFromLB([]pools.Pool{
			{ID: "p-1"},
			{ID: ""},
			{ID: "p-2"},
		})
		assert.Equal(t, []string{"p-1", "p-2"}, got)
	})
}

func TestListenerIDsFromPoolListeners(t *testing.T) {
	t.Run("nil returns empty slice", func(t *testing.T) {
		assert.Empty(t, listenerIDsFromPoolListeners(nil))
	})
	t.Run("filters empty IDs", func(t *testing.T) {
		got := listenerIDsFromPoolListeners([]pools.ListenerID{
			{ID: "l-1"},
			{ID: ""},
			{ID: "l-2"},
		})
		assert.Equal(t, []string{"l-1", "l-2"}, got)
	})
}

func TestAdditionalVipsToDict(t *testing.T) {
	t.Run("nil returns empty slice", func(t *testing.T) {
		assert.Empty(t, additionalVipsToDict(nil))
	})
	t.Run("converts vips to dicts", func(t *testing.T) {
		got := additionalVipsToDict([]loadbalancers.AdditionalVip{
			{SubnetID: "s-1", IPAddress: "10.0.0.1"},
			{SubnetID: "s-2", IPAddress: "10.0.0.2"},
		})
		assert.Equal(t, []any{
			map[string]any{"subnet_id": "s-1", "ip_address": "10.0.0.1"},
			map[string]any{"subnet_id": "s-2", "ip_address": "10.0.0.2"},
		}, got)
	})
}

func TestPersistenceToDict(t *testing.T) {
	t.Run("empty type returns nil", func(t *testing.T) {
		assert.Nil(t, persistenceToDict(pools.SessionPersistence{}))
	})
	t.Run("type only", func(t *testing.T) {
		got := persistenceToDict(pools.SessionPersistence{Type: "SOURCE_IP"})
		assert.Equal(t, map[string]any{"type": "SOURCE_IP"}, got)
	})
	t.Run("type and cookie name", func(t *testing.T) {
		got := persistenceToDict(pools.SessionPersistence{Type: "APP_COOKIE", CookieName: "JSESSIONID"})
		assert.Equal(t, map[string]any{"type": "APP_COOKIE", "cookie_name": "JSESSIONID"}, got)
	})
}

func TestLoadBalancerVipSecurityGroups(t *testing.T) {
	decode := func(t *testing.T, body string) *mqlOpenstackOctaviaLoadBalancer {
		t.Helper()
		var lb loadbalancers.LoadBalancer
		require.NoError(t, json.Unmarshal([]byte(body), &lb))
		return &mqlOpenstackOctaviaLoadBalancer{
			mqlOpenstackOctaviaLoadBalancerInternal: mqlOpenstackOctaviaLoadBalancerInternal{
				cacheVipSecurityGroupIDs: lb.VipSecGroupIDs,
			},
		}
	}

	// Synthetic: Octavia before API 2.29 omits vip_sg_ids; no target showed this.
	t.Run("absent field is null", func(t *testing.T) {
		r := decode(t, `{"id":"lb-1"}`)
		got, err := r.vipSecurityGroups()
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.VipSecurityGroups.State)
	})

	// Synthetic: Octavia 2.29+ with no custom VIP security groups; no target showed this.
	t.Run("empty list is empty, not null", func(t *testing.T) {
		r := decode(t, `{"id":"lb-1","vip_sg_ids":[]}`)
		got, err := r.vipSecurityGroups()
		require.NoError(t, err)
		assert.NotNil(t, got)
		assert.Empty(t, got)
		assert.NotEqual(t, plugin.StateIsSet|plugin.StateIsNull, r.VipSecurityGroups.State)
	})
}

func TestLoadBalancerVipQosPolicy(t *testing.T) {
	// Synthetic: a load balancer without a VIP QoS policy, which Octavia sends
	// as JSON null; no target showed this. The field is null and the runtime
	// (nil here) is not asked for a policy.
	var lb loadbalancers.LoadBalancer
	require.NoError(t, json.Unmarshal([]byte(`{"id":"lb-1","vip_qos_policy_id":null}`), &lb))
	r := &mqlOpenstackOctaviaLoadBalancer{
		mqlOpenstackOctaviaLoadBalancerInternal: mqlOpenstackOctaviaLoadBalancerInternal{
			cacheVipQosPolicyID: lb.VipQosPolicyID,
		},
	}
	got, err := r.vipQosPolicy()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.VipQosPolicy.State)
}
