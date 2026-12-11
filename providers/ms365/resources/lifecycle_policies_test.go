// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"strings"
	"testing"

	igmodels "github.com/microsoftgraph/msgraph-sdk-go/models/identitygovernance"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// Synthetic: a guest policy with every inline property set; no target showed
// this. Field names follow the SDK deserializers of lifecyclePolicy and its
// enforcement action and notification settings.
const guestLifecyclePolicyJSON = `{
  "@odata.type": "#microsoft.graph.identityGovernance.guestLifecyclePolicy",
  "id": "pol-guest",
  "displayName": "Inactive guests",
  "description": "Disable then delete inactive guests",
  "isEnabled": true,
  "gracePeriodInDays": 14,
  "policySource": "userCreated",
  "versionNumber": 3,
  "createdDateTime": "2026-11-01T08:00:00Z",
  "lastModifiedDateTime": "2026-11-20T08:00:00Z",
  "scope": {
    "@odata.type": "#microsoft.graph.identityGovernance.allExcludingGroupsSubjectSet",
    "excludedGroups": [{"id": "g-vip"}]
  },
  "enforcementAction": {
    "@odata.type": "#microsoft.graph.identityGovernance.disableThenDeleteEnforcementAction",
    "deletionGracePeriodInDays": 30
  },
  "notificationSchedule": {
    "offsetsAfterNonComplianceInDays": [1, 7],
    "additionalFallbackRecipients": ["it@example.com"]
  }
}`

func parseLifecyclePolicy(t *testing.T, payload string) igmodels.LifecyclePolicyable {
	t.Helper()
	return parseGraph(t, payload, igmodels.CreateLifecyclePolicyFromDiscriminatorValue).(igmodels.LifecyclePolicyable)
}

func TestNewLifecyclePolicyArgs_GuestPolicy(t *testing.T) {
	args, err := newLifecyclePolicyArgs(parseLifecyclePolicy(t, guestLifecyclePolicyJSON))
	require.NoError(t, err)

	assert.Equal(t, lifecyclePolicyKindGuest, rawString(t, args, "kind"))
	assert.Equal(t, "userCreated", rawString(t, args, "policySource"))
	assert.Equal(t, "disableThenDelete", rawString(t, args, "enforcementAction"))
	assert.Equal(t, int64(30), args["deletionGracePeriodInDays"].Value)
	assert.Equal(t, int64(14), args["gracePeriodInDays"].Value)
	assert.Equal(t, int64(3), args["versionNumber"].Value)
	assert.Equal(t, true, args["isEnabled"].Value)
	assert.Equal(t, []any{int64(1), int64(7)}, args["notificationOffsetsInDays"].Value)
	assert.Equal(t, []any{"it@example.com"}, args["notificationFallbackRecipients"].Value)

	scope, ok := args["scope"].Value.(map[string]any)
	require.True(t, ok, "scope is a dict")
	assert.Equal(t, "#microsoft.graph.identityGovernance.allExcludingGroupsSubjectSet", scope["@odata.type"])
	assert.Contains(t, scope, "excludedGroups")
	requireDictConverts(t, args["scope"])
}

// Synthetic: an agent identity policy that only deletes, and a policy of a
// type this provider does not model with nothing optional set; no target
// showed this.
func TestNewLifecyclePolicyArgs_KindsAndAbsentValues(t *testing.T) {
	args, err := newLifecyclePolicyArgs(parseLifecyclePolicy(t, `{
	  "@odata.type": "#microsoft.graph.identityGovernance.agentIdentityLifecyclePolicy",
	  "id": "pol-agent",
	  "enforcementAction": {"@odata.type": "#microsoft.graph.identityGovernance.deleteOnlyEnforcementAction"}
	}`))
	require.NoError(t, err)
	assert.Equal(t, lifecyclePolicyKindAgentIdentity, rawString(t, args, "kind"))
	assert.Equal(t, "deleteOnly", rawString(t, args, "enforcementAction"))
	assert.Nil(t, args["deletionGracePeriodInDays"].Value, "only disableThenDelete has a deletion grace period")

	args, err = newLifecyclePolicyArgs(parseLifecyclePolicy(t, `{
	  "@odata.type": "#microsoft.graph.identityGovernance.lifecyclePolicy",
	  "id": "pol-base"
	}`))
	require.NoError(t, err)
	assert.Equal(t, lifecyclePolicyKindUnknown, rawString(t, args, "kind"))
	for _, key := range []string{"enforcementAction", "deletionGracePeriodInDays", "gracePeriodInDays", "policySource", "scope", "notificationOffsetsInDays", "notificationFallbackRecipients", "createdDateTime"} {
		assert.Nil(t, args[key].Value, "field %q should be null when Graph reported nothing", key)
	}
}

// Synthetic: one rule of each modeled type; no target showed this.
func TestNewLifecyclePolicyRuleArgs(t *testing.T) {
	coll := parseGraph(t, `{"value": [
	  {"@odata.type": "#microsoft.graph.identityGovernance.inactivityRule", "id": "r1", "isEnabled": true, "gracePeriodInDays": 5, "lastActivityThresholdInDays": 90},
	  {"@odata.type": "#microsoft.graph.identityGovernance.sponsorPresenceRule", "id": "r2", "minimumSponsorCount": 2},
	  {"@odata.type": "#microsoft.graph.identityGovernance.invitationRedemptionRule", "id": "r3", "invitationRedemptionThresholdInDays": 30},
	  {"@odata.type": "#microsoft.graph.identityGovernance.periodicAttestationRule", "id": "r4", "attestationIntervalInDays": 180},
	  {"@odata.type": "#microsoft.graph.identityGovernance.accessPackageAssignmentRequiredRule", "id": "r5"}
	]}`, igmodels.CreateLifecyclePolicyRuleCollectionResponseFromDiscriminatorValue).(igmodels.LifecyclePolicyRuleCollectionResponseable)
	rules := coll.GetValue()
	require.Len(t, rules, 5)

	thresholds := []string{"lastActivityThresholdInDays", "minimumSponsorCount", "invitationRedemptionThresholdInDays", "attestationIntervalInDays"}
	cases := []struct {
		ruleType  string
		threshold string
		value     int64
	}{
		{"inactivity", "lastActivityThresholdInDays", 90},
		{"sponsorPresence", "minimumSponsorCount", 2},
		{"invitationRedemption", "invitationRedemptionThresholdInDays", 30},
		{"periodicAttestation", "attestationIntervalInDays", 180},
		{"accessPackageAssignmentRequired", "", 0},
	}
	for i, c := range cases {
		args := newLifecyclePolicyRuleArgs("pol", rules[i])
		assert.Equal(t, c.ruleType, rawString(t, args, "ruleType"))
		assert.Equal(t, "pol/rules/"+*rules[i].GetId(), args["__id"].Value)
		for _, key := range thresholds {
			if key == c.threshold {
				assert.Equal(t, c.value, args[key].Value, "%s %s", c.ruleType, key)
			} else {
				assert.Nil(t, args[key].Value, "%s %s should be null", c.ruleType, key)
			}
		}
	}

	first := newLifecyclePolicyRuleArgs("pol", rules[0])
	assert.Equal(t, int64(5), first["gracePeriodInDays"].Value)
	assert.Equal(t, true, first["isEnabled"].Value)
	assert.Nil(t, newLifecyclePolicyRuleArgs("pol", rules[1])["gracePeriodInDays"].Value)
}

// Synthetic: two priority configurations; no target showed this.
func TestLifecyclePolicyPriority(t *testing.T) {
	coll := parseGraph(t, `{"value": [
	  {"id": "c1", "subjectType": "user", "orderedPolicyIds": ["a", "b"]},
	  {"id": "c2", "subjectType": "agentIdentity", "orderedPolicyIds": ["c"]}
	]}`, igmodels.CreateLifecyclePolicyPriorityConfigurationCollectionResponseFromDiscriminatorValue).(igmodels.LifecyclePolicyPriorityConfigurationCollectionResponseable)
	configs := append(coll.GetValue(), nil)

	pos, ok := lifecyclePolicyPriority(configs, "b")
	assert.True(t, ok)
	assert.Equal(t, int64(2), pos)
	pos, ok = lifecyclePolicyPriority(configs, "c")
	assert.True(t, ok)
	assert.Equal(t, int64(1), pos)
	_, ok = lifecyclePolicyPriority(configs, "missing")
	assert.False(t, ok)
}

// Synthetic: a non-compliant user with an attestation issue and a plain
// issue; no target showed this.
const userIdentityLifecycleJSON = `{
  "complianceState": "nonCompliant",
  "lastAttestationDateTime": "2026-06-01T00:00:00Z",
  "effectiveGoverningPolicy": {"@odata.type": "#microsoft.graph.identityGovernance.guestLifecyclePolicy", "id": "pol-guest"},
  "complianceIssues": [
    {"@odata.type": "#microsoft.graph.identityGovernance.attestationComplianceIssue", "issueCode": "attestationOverdue", "ruleType": "periodicAttestation", "description": "Not attested", "governingPolicyReferenceId": "pol-guest", "attestationBlockReasons": ["noSponsor"]},
    {"@odata.type": "#microsoft.graph.identityGovernance.complianceIssue", "issueCode": "inactive", "ruleType": "inactivity"}
  ]
}`

func TestFetchUserIdentityLifecycles(t *testing.T) {
	f := newFakeGraph(t, map[string]fakeRoute{
		"/users/u-governed/lifecycle": {status: http.StatusOK, body: userIdentityLifecycleJSON},
		"/users/u-refused/lifecycle":  {status: http.StatusForbidden, body: `{"error":{"code":"Authorization_RequestDenied","message":"denied"}}`},
		// u-ungoverned has no route: the fake answers 404
	})
	data, errs, err := fetchUserIdentityLifecycles(context.Background(), f.client(), []string{"u-governed", "u-ungoverned", "u-refused"})
	require.NoError(t, err)

	require.Contains(t, data, "u-governed")
	lc := data["u-governed"]
	assert.Equal(t, "nonCompliant", *enumPtrString(lc.GetComplianceState()))
	require.NotNil(t, lc.GetEffectiveGoverningPolicy())
	assert.Equal(t, "pol-guest", *lc.GetEffectiveGoverningPolicy().GetId())

	assert.NotContains(t, data, "u-ungoverned")
	assert.NotContains(t, errs, "u-ungoverned", "a user no policy evaluates reads null, not an error")

	assert.NotContains(t, data, "u-refused")
	require.Contains(t, errs, "u-refused")
	assert.Contains(t, errs["u-refused"].Error(), permLifecycleWorkflowsReadAll)

	// the expansion is what makes governingPolicy and complianceIssues readable
	require.NotEmpty(t, f.steps)
	assert.True(t, strings.Contains(f.steps[0], "expand="), "lifecycle request expands its navigation properties: %s", f.steps[0])
}

func TestNewComplianceIssues(t *testing.T) {
	lc := parseGraph(t, userIdentityLifecycleJSON, igmodels.CreateUserIdentityLifecycleFromDiscriminatorValue).(igmodels.UserIdentityLifecycleable)
	issues := newComplianceIssues(lc.GetComplianceIssues())
	require.Len(t, issues, 2)

	assert.Equal(t, "attestationOverdue", *issues[0].IssueCode)
	assert.Equal(t, "periodicAttestation", *issues[0].RuleType)
	assert.Equal(t, "pol-guest", *issues[0].GoverningPolicyReferenceId)
	assert.Equal(t, []string{"noSponsor"}, issues[0].AttestationBlockReasons)

	assert.Equal(t, "inactive", *issues[1].IssueCode)
	assert.Nil(t, issues[1].AttestationBlockReasons, "only attestation issues carry block reasons")
	assert.Nil(t, issues[1].Description)

	runtime, _ := licenseTestEnv(t, nil, nil, nil)
	res, err := newMqlUserIdentityLifecycle(runtime, "u1", lc)
	require.NoError(t, err)
	assert.Equal(t, "pol-guest", res.cacheGoverningPolicyID)
	assert.Equal(t, "nonCompliant", res.ComplianceState.Data)
	require.Len(t, res.ComplianceIssues.Data, 2)
	assert.Equal(t, "attestationOverdue", res.ComplianceIssues.Data[0].(map[string]any)["issueCode"])
	requireDictConverts(t, llx.ArrayData(res.ComplianceIssues.Data, types.Dict))
}
