// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/frontdoor/armfrontdoor/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testWafPolicyID = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/FrontDoorWebApplicationFirewallPolicies/policy1"

func TestFrontDoorManagedRuleExceptions(t *testing.T) {
	// Synthetic: one exception scoped to a single rule, plus a nil entry; no target showed this.
	runtime := cacheIDTestRuntime()
	policy := &mqlAzureSubscriptionFrontDoorServiceWafPolicy{MqlRuntime: runtime}
	policy.Id.Data = testWafPolicyID
	policy.cacheManagedRuleExceptions = []*armfrontdoor.ManagedRuleSetException{
		nil,
		{
			MatchVariable:      to.Ptr(armfrontdoor.ExceptionMatchVariableRequestURI),
			ValueMatchOperator: to.Ptr(armfrontdoor.ExceptionValueMatchOperatorStartsWith),
			MatchValues:        []*string{to.Ptr("/health")},
			Scopes: []*armfrontdoor.ManagedRuleSetScope{{
				RuleSetType:    to.Ptr("Microsoft_DefaultRuleSet"),
				RuleSetVersion: to.Ptr("2.1"),
				RuleGroupScopes: []*armfrontdoor.RuleGroupScope{{
					RuleGroupName: to.Ptr("SQLI"),
					RuleScopes:    []*armfrontdoor.RuleScope{{RuleID: to.Ptr("942100")}},
				}},
			}},
		},
	}

	res, err := policy.managedRuleExceptions()
	require.NoError(t, err)
	require.Len(t, res, 1)
	e := res[0].(*mqlAzureSubscriptionFrontDoorServiceWafPolicyManagedRuleException)
	assert.Equal(t, "RequestUri", e.MatchVariable.Data)
	assert.Equal(t, "StartsWith", e.ValueMatchOperator.Data)
	assert.Equal(t, []any{"/health"}, e.MatchValues.Data)
	assert.True(t, e.Selector.IsNull())
	assert.True(t, e.SelectorMatchOperator.IsNull())

	require.Len(t, e.Scopes.Data, 1)
	scope := e.Scopes.Data[0].(map[string]any)
	// The .lr documents these keys; a renamed JSON key would break queries.
	assert.Equal(t, "Microsoft_DefaultRuleSet", scope["ruleSetType"])
	assert.Equal(t, "2.1", scope["ruleSetVersion"])
	group := scope["ruleGroupScopes"].([]any)[0].(map[string]any)
	assert.Equal(t, "SQLI", group["ruleGroupName"])
	assert.Equal(t, "942100", group["ruleScopes"].([]any)[0].(map[string]any)["ruleId"])
}

func TestManagedRuleSetDefinitionRules(t *testing.T) {
	// Synthetic: a DRS rule with a paranoia level and a bot rule without one; no target showed this.
	runtime := cacheIDTestRuntime()
	def, err := managedRuleSetDefinitionToMql(runtime, &armfrontdoor.ManagedRuleSetDefinition{
		ID: to.Ptr("/subscriptions/s/providers/Microsoft.Network/FrontDoorWebApplicationFirewallManagedRuleSets/drs21"),
		Properties: &armfrontdoor.ManagedRuleSetDefinitionProperties{
			RuleSetType:    to.Ptr("Microsoft_DefaultRuleSet"),
			RuleSetVersion: to.Ptr("2.1"),
			Status:         to.Ptr(armfrontdoor.ManagedRuleSetStatusDeprecated),
			RuleGroups: []*armfrontdoor.ManagedRuleGroupDefinition{{
				RuleGroupName: to.Ptr("SQLI"),
				Rules: []*armfrontdoor.ManagedRuleDefinition{
					{RuleID: to.Ptr("942100"), ParanoiaLevel: to.Ptr(armfrontdoor.ParanoiaLevelPL2)},
					{RuleID: to.Ptr("Bot100100")},
					nil,
				},
			}},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "Deprecated", def.Status.Data)

	groups, err := def.ruleGroups()
	require.NoError(t, err)
	require.Len(t, groups, 1)
	rules, err := groups[0].(*mqlAzureSubscriptionFrontDoorServiceManagedRuleSetDefinitionRuleGroup).rules()
	require.NoError(t, err)
	require.Len(t, rules, 2)
	assert.Equal(t, "PL2", rules[0].(*mqlAzureSubscriptionFrontDoorServiceManagedRuleSetDefinitionRule).ParanoiaLevel.Data)
	assert.True(t, rules[1].(*mqlAzureSubscriptionFrontDoorServiceManagedRuleSetDefinitionRule).ParanoiaLevel.IsNull())

	// A definition without an id has no cache key and is skipped.
	none, err := managedRuleSetDefinitionToMql(runtime, &armfrontdoor.ManagedRuleSetDefinition{})
	require.NoError(t, err)
	assert.Nil(t, none)
}

func TestFindManagedRuleSetDefinition(t *testing.T) {
	// Synthetic: no target showed this.
	mk := func(typ, version string) *mqlAzureSubscriptionFrontDoorServiceManagedRuleSetDefinition {
		d := &mqlAzureSubscriptionFrontDoorServiceManagedRuleSetDefinition{}
		d.RuleSetType.Data = typ
		d.RuleSetVersion.Data = version
		return d
	}
	drs20, drs21 := mk("Microsoft_DefaultRuleSet", "2.0"), mk("Microsoft_DefaultRuleSet", "2.1")
	defs := []any{drs20, drs21}
	assert.Same(t, drs21, findManagedRuleSetDefinition(defs, "microsoft_defaultruleset", "2.1"))
	assert.Same(t, drs20, findManagedRuleSetDefinition(defs, "Microsoft_DefaultRuleSet", "2.0"))
	assert.Nil(t, findManagedRuleSetDefinition(defs, "Microsoft_DefaultRuleSet", "1.0"))
	assert.Nil(t, findManagedRuleSetDefinition(defs, "", ""))
}
