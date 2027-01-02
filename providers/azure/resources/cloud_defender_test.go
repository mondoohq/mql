// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	security "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/security/armsecurity"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestCommonPricingArgs(t *testing.T) {
	t.Run("FullProperties", func(t *testing.T) {
		enablementTime := time.Date(2025, 6, 15, 10, 0, 0, 0, time.UTC)
		props := &security.PricingProperties{
			PricingTier:             ptr(security.PricingTierStandard),
			SubPlan:                 new("P2"),
			Enforce:                 ptr(security.EnforceTrue),
			Deprecated:              new(false),
			FreeTrialRemainingTime:  new("P30D"),
			EnablementTime:          &enablementTime,
			Inherited:               ptr(security.InheritedFalse),
			InheritedFrom:           new("/subscriptions/parent-sub"),
			ReplacedBy:              []*string{new("plan-a"), new("plan-b")},
			ResourcesCoverageStatus: ptr(security.ResourcesCoverageStatusFullyCovered),
		}

		args := commonPricingArgs(props, "azure.subscription.cloudDefenderService.defenderForServers", "test-sub-123")

		assert.Equal(t, "azure.subscription.cloudDefenderService.defenderForServers/test-sub-123", args["__id"].Value)
		assert.Equal(t, "test-sub-123", args["subscriptionId"].Value)
		assert.Equal(t, true, args["enabled"].Value)
		assert.Equal(t, "Standard", args["pricingTier"].Value)
		assert.Equal(t, "P2", args["subPlan"].Value)
		assert.Equal(t, true, args["enforce"].Value)
		assert.Equal(t, false, args["deprecated"].Value)
		assert.Equal(t, "P30D", args["freeTrialRemainingTime"].Value)
		assert.Equal(t, &enablementTime, args["enablementTime"].Value)
		assert.Equal(t, false, args["inherited"].Value)
		assert.Equal(t, "/subscriptions/parent-sub", args["inheritedFrom"].Value)
		assert.Equal(t, "FullyCovered", args["resourcesCoverageStatus"].Value)

		replacedBy := args["replacedBy"].Value.([]any)
		require.Len(t, replacedBy, 2)
		assert.Equal(t, "plan-a", replacedBy[0])
		assert.Equal(t, "plan-b", replacedBy[1])
	})

	t.Run("FreeTier", func(t *testing.T) {
		props := &security.PricingProperties{
			PricingTier: ptr(security.PricingTierFree),
		}

		args := commonPricingArgs(props, "azure.subscription.cloudDefenderService.defenderForApis", "sub-456")

		assert.Equal(t, false, args["enabled"].Value)
		assert.Equal(t, "Free", args["pricingTier"].Value)
	})

	t.Run("NilFields", func(t *testing.T) {
		props := &security.PricingProperties{}

		args := commonPricingArgs(props, "azure.subscription.cloudDefenderService.defenderForKeyVaults", "sub-789")

		assert.Equal(t, false, args["enabled"].Value)
		assert.Equal(t, "", args["pricingTier"].Value)
		assert.Equal(t, "", args["subPlan"].Value)
		assert.Equal(t, false, args["enforce"].Value)
		assert.Equal(t, false, args["deprecated"].Value)
		assert.Equal(t, "", args["freeTrialRemainingTime"].Value)
		assert.Nil(t, args["enablementTime"].Value)
		assert.Equal(t, false, args["inherited"].Value)
		assert.Equal(t, "", args["inheritedFrom"].Value)
		assert.Equal(t, "", args["resourcesCoverageStatus"].Value)

		replacedBy := args["replacedBy"].Value.([]any)
		assert.Empty(t, replacedBy)
	})

	t.Run("NilProperties", func(t *testing.T) {
		args := commonPricingArgs(nil, "azure.subscription.cloudDefenderService.defenderForServers", "sub-nil")

		assert.Equal(t, "azure.subscription.cloudDefenderService.defenderForServers/sub-nil", args["__id"].Value)
		assert.Equal(t, "sub-nil", args["subscriptionId"].Value)
		assert.Equal(t, false, args["enabled"].Value)
		assert.Equal(t, "", args["pricingTier"].Value)
		assert.Equal(t, "", args["subPlan"].Value)
		assert.Equal(t, false, args["enforce"].Value)
		assert.Equal(t, false, args["deprecated"].Value)
		assert.Equal(t, "", args["freeTrialRemainingTime"].Value)
		assert.Nil(t, args["enablementTime"].Value)
		assert.Equal(t, false, args["inherited"].Value)
		assert.Equal(t, "", args["inheritedFrom"].Value)
		assert.Equal(t, "", args["resourcesCoverageStatus"].Value)

		replacedBy := args["replacedBy"].Value.([]any)
		assert.Empty(t, replacedBy)
	})

	t.Run("EnforceEnum", func(t *testing.T) {
		propsFalse := &security.PricingProperties{
			Enforce: ptr(security.EnforceFalse),
		}
		args := commonPricingArgs(propsFalse, "test", "sub")
		assert.Equal(t, false, args["enforce"].Value)

		propsTrue := &security.PricingProperties{
			Enforce: ptr(security.EnforceTrue),
		}
		args = commonPricingArgs(propsTrue, "test", "sub")
		assert.Equal(t, true, args["enforce"].Value)
	})

	t.Run("InheritedEnum", func(t *testing.T) {
		propsFalse := &security.PricingProperties{
			Inherited: ptr(security.InheritedFalse),
		}
		args := commonPricingArgs(propsFalse, "test", "sub")
		assert.Equal(t, false, args["inherited"].Value)

		propsTrue := &security.PricingProperties{
			Inherited: ptr(security.InheritedTrue),
		}
		args = commonPricingArgs(propsTrue, "test", "sub")
		assert.Equal(t, true, args["inherited"].Value)
	})
}

func TestArgsFromContactProperties(t *testing.T) {
	t.Run("FullProperties", func(t *testing.T) {
		props := &security.ContactProperties{
			Emails:    new("admin@example.com;security@example.com"),
			IsEnabled: new(true),
			Phone:     new("+1-555-0100"),
		}

		args := argsFromContactProperties(props)

		assert.Equal(t, true, args["isEnabled"].Value)
		assert.Equal(t, "+1-555-0100", args["phone"].Value)

		emails := args["emails"].Value.([]any)
		require.Len(t, emails, 2)
		assert.Equal(t, "admin@example.com", emails[0])
		assert.Equal(t, "security@example.com", emails[1])
	})

	t.Run("NilOptionalFields", func(t *testing.T) {
		props := &security.ContactProperties{}

		args := argsFromContactProperties(props)

		assert.Nil(t, args["isEnabled"].Value)
		assert.Nil(t, args["phone"].Value)
	})

	t.Run("NilProperties", func(t *testing.T) {
		args := argsFromContactProperties(nil)
		assert.Empty(t, args)
	})

	t.Run("DisabledContact", func(t *testing.T) {
		props := &security.ContactProperties{
			IsEnabled: new(false),
		}

		args := argsFromContactProperties(props)
		assert.Equal(t, false, args["isEnabled"].Value)
	})
}

// TestSplitSecurityContactEmails pins the empty case.
//
// strings.Split("", ";") returns []string{""}, so a contact with a phone number
// and no email used to report emails: [""] -- one element, not zero. A check
// phrased `securityContacts.any(emails.length > 0)` passed on a subscription
// with no email contact configured at all, which is the inverse of the finding
// it exists to raise.
func TestSplitSecurityContactEmails(t *testing.T) {
	for _, tc := range []struct {
		name  string
		input *string
		want  []any
	}{
		{"nil is no addresses", nil, []any{}},
		{"empty string is no addresses, not one empty address", new(""), []any{}},
		{"a separator with nothing around it yields nothing", new(";"), []any{}},
		{"single address", new("soc@example.com"), []any{"soc@example.com"}},
		{"multiple addresses", new("a@example.com;b@example.com"), []any{"a@example.com", "b@example.com"}},
		{"surrounding spaces are trimmed", new(" a@example.com ; b@example.com "), []any{"a@example.com", "b@example.com"}},
		{"empty entries are dropped", new("a@example.com;;b@example.com"), []any{"a@example.com", "b@example.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, splitSecurityContactEmails(tc.input))
		})
	}
}

func TestSimpleDefenderDict(t *testing.T) {
	t.Run("Enabled", func(t *testing.T) {
		tv := &plugin.TValue[bool]{Data: true}
		got, err := simpleDefenderDict(tv)
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"enabled": true}, got)
	})

	t.Run("Disabled", func(t *testing.T) {
		tv := &plugin.TValue[bool]{Data: false}
		got, err := simpleDefenderDict(tv)
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"enabled": false}, got)
	})

	t.Run("Propagates underlying error", func(t *testing.T) {
		want := errors.New("boom")
		tv := &plugin.TValue[bool]{Error: want}
		_, err := simpleDefenderDict(tv)
		assert.ErrorIs(t, err, want)
	})
}

func TestDefenderForAIServicesFromPricing(t *testing.T) {
	// Synthetic: Standard plan with prompt evidence on and Purview sharing off; no target showed this.
	props := &security.PricingProperties{
		PricingTier: ptr(security.PricingTierStandard),
		Extensions: []*security.Extension{
			{Name: new("AIPromptEvidence"), IsEnabled: ptr(security.IsEnabledTrue)},
			{Name: new("AIPromptSharingWithPurview"), IsEnabled: ptr(security.IsEnabledFalse)},
		},
	}
	res, err := defenderForAIServicesFromPricing(cacheIDTestRuntime(), "sub-1", props)
	require.NoError(t, err)
	assert.True(t, res.Enabled.Data)

	// Primed from the pricing response, so no API call is needed here.
	exts, err := res.extensions()
	require.NoError(t, err)
	require.Len(t, exts, 2)
	evidence := exts[0].(*mqlAzureSubscriptionCloudDefenderServiceDefenderForAIServicesExtension)
	sharing := exts[1].(*mqlAzureSubscriptionCloudDefenderServiceDefenderForAIServicesExtension)
	assert.Equal(t, "AIPromptEvidence", evidence.Name.Data)
	assert.True(t, evidence.IsEnabled.Data)
	assert.Equal(t, "AIPromptSharingWithPurview", sharing.Name.Data)
	assert.False(t, sharing.IsEnabled.Data)
}

func TestDefenderForAIServicesWithoutExtensions(t *testing.T) {
	// Synthetic: Free tier plan, which carries no extensions; no target showed this.
	res, err := defenderForAIServicesFromPricing(cacheIDTestRuntime(), "sub-1",
		&security.PricingProperties{PricingTier: ptr(security.PricingTierFree)})
	require.NoError(t, err)
	exts, err := res.extensions()
	require.NoError(t, err)
	assert.Empty(t, exts)
}

// Synthetic: the records have the shape of ARM's pricing API. On a subscription
// with 14 Standard plans, 4 of them with extensions, every list record was equal
// to its Get.
func TestDefenderPricings(t *testing.T) {
	const cspm = `{"name":"CloudPosture","properties":{"pricingTier":"Standard","extensions":[{"name":"AgentlessVmScanning","isEnabled":"True"}]}}`

	setup := func(t *testing.T, listStatus int, listBody string) (*arm.ClientOptions, *[]string) {
		var calls []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, plan, _ := strings.Cut(r.URL.Path, "/pricings")
			calls = append(calls, "GET"+plan)
			switch plan {
			case "":
				w.WriteHeader(listStatus)
				_, _ = w.Write([]byte(listBody))
			case "/Api":
				_, _ = w.Write([]byte(`{"name":"Api","properties":{"pricingTier":"Free"}}`))
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		t.Cleanup(srv.Close)
		return &arm.ClientOptions{ClientOptions: policy.ClientOptions{
			Cloud: cloud.Configuration{Services: map[cloud.ServiceName]cloud.ServiceConfiguration{
				cloud.ResourceManager: {Endpoint: srv.URL, Audience: "https://management.azure.com"},
			}},
			Transport:                       srv.Client(),
			Retry:                           policy.RetryOptions{MaxRetries: -1},
			InsecureAllowCredentialWithHTTP: true,
		}}, &calls
	}

	t.Run("one list answers for every plan", func(t *testing.T) {
		opts, calls := setup(t, http.StatusOK, `{"value":[null,`+cspm+`,{"name":"KeyVaults","properties":{"pricingTier":"Free"}}]}`)
		var p defenderPricings
		posture, err := p.get(context.Background(), staticToken{}, opts, "s", "CloudPosture")
		require.NoError(t, err)
		assert.Equal(t, security.PricingTierStandard, *posture.PricingTier)
		require.Len(t, posture.Extensions, 1)
		assert.Equal(t, "AgentlessVmScanning", *posture.Extensions[0].Name)
		vaults, err := p.get(context.Background(), staticToken{}, opts, "s", "KeyVaults")
		require.NoError(t, err)
		assert.Equal(t, security.PricingTierFree, *vaults.PricingTier)
		assert.Equal(t, []string{"GET"}, *calls)
	})

	t.Run("a plan missing from the list is read on its own", func(t *testing.T) {
		opts, calls := setup(t, http.StatusOK, `{"value":[`+cspm+`]}`)
		var p defenderPricings
		api, err := p.get(context.Background(), staticToken{}, opts, "s", "Api")
		require.NoError(t, err)
		assert.Equal(t, security.PricingTierFree, *api.PricingTier)
		_, err = p.get(context.Background(), staticToken{}, opts, "s", "Retired")
		require.Error(t, err)
		assert.Equal(t, []string{"GET", "GET/Api", "GET/Retired"}, *calls)
	})

	t.Run("a refused list falls back to the plan, and is not repeated", func(t *testing.T) {
		opts, calls := setup(t, http.StatusForbidden, `{}`)
		var p defenderPricings
		for range 2 {
			_, err := p.get(context.Background(), staticToken{}, opts, "s", "Api")
			require.NoError(t, err)
		}
		assert.Equal(t, []string{"GET", "GET/Api", "GET/Api"}, *calls)
	})
}

func TestParseSuppressionRuleDates(t *testing.T) {
	const ruleID = "/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Security/alertsSuppressionRules/ex-rule"
	page := func(properties string) []byte {
		return []byte(`{"value":[{"id":"` + ruleID + `","name":"ex-rule","properties":` + properties + `}]}`)
	}
	expiration := time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC)

	// Measured: Azure Resource Manager list response, api-version 2019-01-01-preview, 2026-12-31.
	t.Run("spelling the API returns", func(t *testing.T) {
		dates, err := parseSuppressionRuleDates(page(`{"alertType":"VM_EICAR","comment":"Lab test","expirationDateUTC":"2027-06-30T00:00:00Z","lastModifiedUTC":"2026-12-31T16:08:31.780854Z","reason":"FalsePositive","state":"Enabled"}`))
		require.NoError(t, err)
		assert.Equal(t, &expiration, dates[ruleID].ExpirationDate)
		lastModified := time.Date(2026, 12, 31, 16, 8, 31, 780854000, time.UTC)
		assert.Equal(t, &lastModified, dates[ruleID].LastModified)
	})

	// Synthetic: the spelling of the API specification; no target showed this.
	t.Run("documented spelling", func(t *testing.T) {
		dates, err := parseSuppressionRuleDates(page(`{"expirationDateUtc":"2027-06-30T00:00:00Z","state":"Enabled"}`))
		require.NoError(t, err)
		assert.Equal(t, &expiration, dates[ruleID].ExpirationDate)
	})

	// Synthetic: a permanent rule must stay null, not become a zero date; no target showed this.
	t.Run("no expiration", func(t *testing.T) {
		dates, err := parseSuppressionRuleDates(page(`{"state":"Enabled"}`))
		require.NoError(t, err)
		require.Contains(t, dates, ruleID)
		assert.Nil(t, dates[ruleID].ExpirationDate)
	})

	// Synthetic: a date that does not parse is an error, not a permanent rule; no target showed this.
	t.Run("malformed date", func(t *testing.T) {
		_, err := parseSuppressionRuleDates(page(`{"expirationDateUTC":"soon"}`))
		assert.Error(t, err)
	})
}
