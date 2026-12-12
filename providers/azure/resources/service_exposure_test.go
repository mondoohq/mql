// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Every case below is synthetic: the settings shapes the ARM APIs return; no
// live resource was read for them.

func TestDefaultActionInternetReachable(t *testing.T) {
	cases := []struct {
		name          string
		pna           string
		defaultAction string
		ipRules       []string
		want          bool
	}{
		{"public access disabled", "Disabled", "Allow", nil, false},
		{"default allow", "Enabled", "Allow", nil, true},
		{"no rule set reported", "", "", nil, true},
		{"deny with no rules", "Enabled", "Deny", nil, false},
		{"deny with an office range", "Enabled", "Deny", []string{"203.0.113.0/24"}, false},
		{"deny with any address", "Enabled", "Deny", []string{"0.0.0.0/0"}, true},
		{"deny with halves together", "Enabled", "Deny", []string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{"deny is case-insensitive", "Enabled", "deny", []string{"203.0.113.7"}, false},
		{"disabled beats an open rule", "Disabled", "Deny", []string{"0.0.0.0/0"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, defaultActionInternetReachable(c.pna, c.defaultAction, c.ipRules))
		})
	}
}

func TestManagedHsmInternetReachable(t *testing.T) {
	cases := []struct {
		name          string
		pna           string
		hasRuleSet    bool
		defaultAction string
		ipRules       []string
		serviceTags   []string
		want, known   bool
	}{
		{"no rule set", "Enabled", false, "", nil, nil, true, true},
		{"no rule set, public access disabled", "Disabled", false, "", nil, nil, false, true},
		{"default allow", "Enabled", true, "Allow", nil, nil, true, true},
		{"deny, narrow ip", "Enabled", true, "Deny", []string{"203.0.113.0/24"}, nil, false, true},
		{"deny, open ip", "Enabled", true, "Deny", []string{"0.0.0.0/0"}, nil, true, true},
		{"deny, Internet tag", "Enabled", true, "Deny", nil, []string{"Internet"}, true, true},
		{"deny, other tag is unknown", "Enabled", true, "Deny", nil, []string{"AzureCloud"}, false, false},
		{"deny, open ip beside other tag", "Enabled", true, "Deny", []string{"0.0.0.0/0"}, []string{"AzureCloud"}, true, true},
		{"disabled with other tag", "Disabled", true, "Deny", nil, []string{"AzureCloud"}, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, known := managedHsmInternetReachable(c.pna, c.hasRuleSet, c.defaultAction, c.ipRules, c.serviceTags)
			assert.Equal(t, c.known, known, "known")
			if c.known {
				assert.Equal(t, c.want, got)
			}
		})
	}
}

func TestCosmosAccountInternetReachable(t *testing.T) {
	cases := []struct {
		name                   string
		pna                    string
		ipRangeFilter          []string
		vnetKnown, vnetEnabled bool
		want, known            bool
	}{
		{"public access disabled", "Disabled", nil, true, false, false, true},
		{"no ip rules, no vnet filter", "Enabled", nil, true, false, true, true},
		{"no ip rules, vnet filter on", "Enabled", nil, true, true, false, true},
		{"no ip rules, vnet filter not reported", "Enabled", nil, false, false, false, false},
		{"azure datacenters only", "Enabled", []string{"0.0.0.0"}, true, false, false, true},
		{"azure datacenters beside an office range", "Enabled", []string{"0.0.0.0", "203.0.113.0/24"}, true, false, false, true},
		{"portal addresses", "Enabled", []string{"13.91.105.215", "4.210.172.107", "13.88.56.148", "40.91.218.243"}, true, false, false, true},
		{"open range", "Enabled", []string{"0.0.0.0/0"}, true, true, true, true},
		{"halves together", "Enabled", []string{"0.0.0.0/1", "128.0.0.0/1"}, true, false, true, true},
		{"ip rule decides even with vnet filter unknown", "Enabled", []string{"203.0.113.7"}, false, false, false, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, known := cosmosAccountInternetReachable(c.pna, c.ipRangeFilter, c.vnetKnown, c.vnetEnabled)
			assert.Equal(t, c.known, known, "known")
			if c.known {
				assert.Equal(t, c.want, got)
			}
		})
	}
}

func TestRedisInternetReachable(t *testing.T) {
	cases := []struct {
		name   string
		pna    string
		subnet string
		ranges [][2]string
		want   bool
	}{
		{"public access disabled", "Disabled", "", nil, false},
		{"vnet injected", "Enabled", "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/redis", nil, false},
		{"no firewall rules", "Enabled", "", nil, true},
		{"public access not reported, no rules", "", "", nil, true},
		{"narrow rule", "Enabled", "", [][2]string{{"203.0.113.0", "203.0.113.255"}}, false},
		{"whole ipv4 range", "Enabled", "", [][2]string{{"0.0.0.0", "255.255.255.255"}}, true},
		{"rules splitting the space", "Enabled", "", [][2]string{{"0.0.0.0", "127.255.255.255"}, {"128.0.0.0", "255.255.255.255"}}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, redisInternetReachable(c.pna, c.subnet, c.ranges))
		})
	}
}

func TestSynapseWorkspaceInternetReachable(t *testing.T) {
	cases := []struct {
		name   string
		pna    string
		ranges [][2]string
		want   bool
	}{
		{"public access disabled with an open rule", "Disabled", [][2]string{{"0.0.0.0", "255.255.255.255"}}, false},
		{"no rules", "Enabled", nil, false},
		{"azure services rule only", "Enabled", [][2]string{{"0.0.0.0", "0.0.0.0"}}, false},
		{"whole ipv4 range", "Enabled", [][2]string{{"0.0.0.0", "255.255.255.255"}}, true},
		{"rules splitting the space", "Enabled", [][2]string{{"0.0.0.0", "127.255.255.255"}, {"128.0.0.0", "255.255.255.255"}}, true},
		{"narrow rule beside azure services", "Enabled", [][2]string{{"0.0.0.0", "0.0.0.0"}, {"203.0.113.0", "203.0.113.255"}}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, synapseWorkspaceInternetReachable(c.pna, c.ranges))
		})
	}
}

// Synthetic: registry settings shapes; no live registry was read.
func TestRegistryInternetReachable(t *testing.T) {
	cases := []struct {
		name          string
		sku           string
		pna           string
		defaultAction string
		ipRules       []string
		want          bool
	}{
		{"public access disabled", "Premium", "Disabled", "Allow", nil, false},
		{"standard registry ignores rules", "Standard", "Enabled", "Deny", []string{"203.0.113.0/24"}, true},
		{"basic registry with no rule set", "Basic", "Enabled", "", nil, true},
		{"premium default allow", "Premium", "Enabled", "Allow", nil, true},
		{"premium deny with office range", "Premium", "Enabled", "Deny", []string{"203.0.113.0/24"}, false},
		{"premium deny with halves together", "Premium", "Enabled", "Deny", []string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{"sku name is case-insensitive", "premium", "Enabled", "Deny", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, registryInternetReachable(tc.sku, tc.pna, tc.defaultAction, tc.ipRules))
		})
	}
}

// Synthetic: container app ingress shapes; no live app was read.
func TestContainerAppIngressInternetReachable(t *testing.T) {
	cases := []struct {
		name        string
		enabled     bool
		external    bool
		envInternal bool
		envPna      string
		allow, deny []string
		want        bool
	}{
		{"external ingress, no restrictions", true, true, false, "Enabled", nil, nil, true},
		{"environment reports no public access setting", true, true, false, "", nil, nil, true},
		{"ingress disabled", false, true, false, "Enabled", nil, nil, false},
		{"internal ingress", true, false, false, "Enabled", nil, nil, false},
		{"internal environment", true, true, true, "Enabled", nil, nil, false},
		{"environment public access disabled", true, true, false, "Disabled", nil, nil, false},
		{"allow an office range", true, true, false, "Enabled", []string{"203.0.113.0/24"}, nil, false},
		{"allow halves together", true, true, false, "Enabled", []string{"0.0.0.0/1", "128.0.0.0/1"}, nil, true},
		{"deny one range leaves the rest open", true, true, false, "Enabled", nil, []string{"198.51.100.0/24"}, true},
		{"deny every IPv4 address", true, true, false, "Enabled", nil, []string{"0.0.0.0/0"}, false},
		{"deny halves together", true, true, false, "Enabled", nil, []string{"0.0.0.0/1", "128.0.0.0/1"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, containerAppIngressInternetReachable(tc.enabled, tc.external, tc.envInternal, tc.envPna, tc.allow, tc.deny))
		})
	}
}
