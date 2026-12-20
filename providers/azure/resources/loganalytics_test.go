// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/operationalinsights/armoperationalinsights/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testSummaryRuleID = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.OperationalInsights/workspaces/ws/summaryLogs/rule1"

func TestSummaryRuleArgs(t *testing.T) {
	t.Run("absent properties stay null", func(t *testing.T) {
		// Synthetic: a rule with no properties block; no target showed this.
		args := summaryRuleArgs(&armoperationalinsights.SummaryLogs{ID: to.Ptr(testSummaryRuleID)})
		for _, k := range []string{"active", "query", "binSizeMinutes", "binDelaySeconds", "binStartAt", "statusCode"} {
			assert.Nil(t, args[k].Value, k)
		}
	})
	t.Run("rule definition is read", func(t *testing.T) {
		// Synthetic: every RuleDefinition member set; no target showed this.
		start := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
		args := summaryRuleArgs(&armoperationalinsights.SummaryLogs{
			ID: to.Ptr(testSummaryRuleID),
			Properties: &armoperationalinsights.SummaryLogsProperties{
				DisplayName: to.Ptr("Hourly sign-ins"),
				RuleType:    to.Ptr(armoperationalinsights.RuleTypeEnumUser),
				IsActive:    to.Ptr(false),
				StatusCode:  to.Ptr(armoperationalinsights.StatusCodeEnumDataPlaneError),
				RuleDefinition: &armoperationalinsights.RuleDefinition{
					Query:            to.Ptr("SigninLogs | summarize count() by UserPrincipalName"),
					DestinationTable: to.Ptr("SigninSummary_CL"),
					BinSize:          to.Ptr[int32](60),
					BinDelay:         to.Ptr[int32](300),
					BinStartTime:     &start,
					TimeSelector:     to.Ptr(armoperationalinsights.TimeSelectorEnumTimeGenerated),
				},
			},
		})
		assert.Equal(t, "Hourly sign-ins", args["displayName"].Value)
		assert.Equal(t, "User", args["ruleType"].Value)
		assert.Equal(t, false, args["active"].Value)
		assert.Equal(t, "DataPlaneError", args["statusCode"].Value)
		assert.Equal(t, "SigninSummary_CL", args["destinationTable"].Value)
		assert.Equal(t, int64(60), args["binSizeMinutes"].Value)
		assert.Equal(t, int64(300), args["binDelaySeconds"].Value)
		assert.Equal(t, &start, args["binStartAt"].Value)
		assert.Equal(t, "TimeGenerated", args["timeSelector"].Value)
	})
}

func TestSummaryRuleToMql(t *testing.T) {
	runtime := cacheIDTestRuntime()

	t.Run("a rule without an id is skipped", func(t *testing.T) {
		// Synthetic: no target showed this.
		r, err := summaryRuleToMql(runtime, &armoperationalinsights.SummaryLogs{Name: to.Ptr("rule0")})
		require.NoError(t, err)
		assert.Nil(t, r)
	})

	t.Run("a rule without an identity has a null resourceIdentity", func(t *testing.T) {
		// Synthetic: no target showed this.
		r, err := summaryRuleToMql(runtime, &armoperationalinsights.SummaryLogs{ID: to.Ptr(testSummaryRuleID)})
		require.NoError(t, err)
		require.NotNil(t, r)
		assert.True(t, r.ResourceIdentity.IsNull())
	})

	t.Run("the user-assigned identity is attached", func(t *testing.T) {
		// Synthetic: no target showed this.
		const uami = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/summarizer"
		r, err := summaryRuleToMql(cacheIDTestRuntime(), &armoperationalinsights.SummaryLogs{
			ID: to.Ptr(testSummaryRuleID + "-2"),
			Identity: &armoperationalinsights.SummaryLogsIdentity{
				Type:                   to.Ptr(armoperationalinsights.SummaryLogsIdentityTypeUserAssigned),
				UserAssignedIdentities: map[string]*armoperationalinsights.SummaryLogsUserIdentityProperties{uami: {}},
			},
		})
		require.NoError(t, err)
		ident := r.ResourceIdentity.Data
		require.NotNil(t, ident)
		assert.Equal(t, "UserAssigned", ident.Type.Data)
		assert.Equal(t, []string{uami}, ident.cacheUserAssignedIdentityIds)
	})
}
