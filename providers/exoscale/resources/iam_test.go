// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	v3 "github.com/exoscale/egoscale/v3"
	"github.com/stretchr/testify/assert"
)

func testPolicy(strategy string, services map[string]v3.IAMServicePolicy) *v3.IAMPolicy {
	return &v3.IAMPolicy{
		DefaultServiceStrategy: v3.IAMPolicyDefaultServiceStrategy(strategy),
		Services:               services,
	}
}

func servicePolicy(kind string, rules ...v3.IAMServicePolicyRule) v3.IAMServicePolicy {
	return v3.IAMServicePolicy{Type: v3.IAMServicePolicyType(kind), Rules: rules}
}

// Synthetic: policies built from the strategy and service types the API
// documents; no organization was read.
func TestPolicyAllowsAllServices(t *testing.T) {
	alwaysAllow := v3.IAMServicePolicyRule{Action: v3.IAMServicePolicyRuleActionAllow, Expression: "true"}

	tests := []struct {
		name    string
		policy  *v3.IAMPolicy
		allowed bool
		known   bool
	}{
		{"allow default, no service policy", testPolicy("allow", nil), true, true},
		{"allow default, only allow services", testPolicy("allow", map[string]v3.IAMServicePolicy{
			"compute": servicePolicy("allow"), "sos": servicePolicy("allow"),
		}), true, true},
		{"allow default, one service denied", testPolicy("allow", map[string]v3.IAMServicePolicy{
			"compute": servicePolicy("allow"), "iam": servicePolicy("deny"),
		}), false, true},
		{"deny default, no service policy", testPolicy("deny", nil), false, true},
		{"deny default, one service denied", testPolicy("deny", map[string]v3.IAMServicePolicy{
			"compute": servicePolicy("allow"), "iam": servicePolicy("deny"),
		}), false, true},
		// A rules service whose expression always matches allows everything,
		// so it must not read as restricted.
		{"allow default, rules service", testPolicy("allow", map[string]v3.IAMServicePolicy{
			"sos": servicePolicy("rules", alwaysAllow),
		}), false, false},
		// Naming every service under a deny default allows everything too.
		{"deny default, allow services", testPolicy("deny", map[string]v3.IAMServicePolicy{
			"compute": servicePolicy("allow"), "sos": servicePolicy("allow"),
		}), false, false},
		{"deny default, rules service", testPolicy("deny", map[string]v3.IAMServicePolicy{
			"sos": servicePolicy("rules", alwaysAllow),
		}), false, false},
		{"allow default, unknown service type", testPolicy("allow", map[string]v3.IAMServicePolicy{
			"sos": servicePolicy(""),
		}), false, false},
		{"unknown default strategy", testPolicy("", nil), false, false},
		{"unknown default strategy, one service denied", testPolicy("audit", map[string]v3.IAMServicePolicy{
			"iam": servicePolicy("deny"),
		}), false, false},
		{"no policy", nil, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			allowed, known := policyAllowsAllServices(tc.policy)
			assert.Equal(t, tc.known, known, "known")
			assert.Equal(t, tc.allowed, allowed, "allowed")
		})
	}
}

// Synthetic: policies built from the strategy and service types the API
// documents; no organization was read.
func TestPolicyAllowsService(t *testing.T) {
	tests := []struct {
		name    string
		policy  *v3.IAMPolicy
		allowed bool
		known   bool
	}{
		{"service allowed under deny default", testPolicy("deny", map[string]v3.IAMServicePolicy{"iam": servicePolicy("allow")}), true, true},
		{"service denied under allow default", testPolicy("allow", map[string]v3.IAMServicePolicy{"iam": servicePolicy("deny")}), false, true},
		{"no service policy, allow default", testPolicy("allow", map[string]v3.IAMServicePolicy{"sos": servicePolicy("deny")}), true, true},
		{"no service policy, deny default", testPolicy("deny", map[string]v3.IAMServicePolicy{"sos": servicePolicy("allow")}), false, true},
		// Expressions decide, whatever the default says.
		{"rules service, deny default", testPolicy("deny", map[string]v3.IAMServicePolicy{"iam": servicePolicy("rules")}), false, false},
		{"rules service, allow default", testPolicy("allow", map[string]v3.IAMServicePolicy{"iam": servicePolicy("rules")}), false, false},
		{"unknown service type", testPolicy("allow", map[string]v3.IAMServicePolicy{"iam": servicePolicy("")}), false, false},
		{"no service policy, unknown default strategy", testPolicy("", nil), false, false},
		{"no policy", nil, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			allowed, known := policyAllowsService(tc.policy, "iam")
			assert.Equal(t, tc.known, known, "known")
			assert.Equal(t, tc.allowed, allowed, "allowed")
		})
	}
}
