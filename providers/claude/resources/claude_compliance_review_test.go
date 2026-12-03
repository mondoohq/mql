// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
)

func TestComplianceReviewCaseArgsClosed(t *testing.T) {
	// Synthetic: shaped like the compliance_review_case object in the
	// Compliance Review API reference.
	c := decodeAPI[anthropic.BetaComplianceReviewCase](t, `{
		"id": "rvc_01", "type": "compliance_review_case",
		"organization_id": "00000000-0000-0000-0000-000000000000",
		"workspace_id": "wrkspc_01",
		"policy_categories": ["cyber", "compromised_key"],
		"enforcement_action": {"type": "api_key_disabled"},
		"status": {"type": "closed", "reason": {"type": "window_ended"}},
		"transcripts": [
			{"item_id": "msg_1", "user_profile_id": "uprof_a"},
			{"item_id": "msg_2", "user_profile_id": "uprof_b"},
			{"item_id": "msg_3", "user_profile_id": "uprof_a"},
			{"item_id": "msg_4", "user_profile_id": null}
		],
		"created_at": "2026-11-01T00:00:00Z", "updated_at": "2026-11-08T00:00:00Z"
	}`)
	args := complianceReviewCaseArgs(c)
	assert.Equal(t, "closed", args["status"].Value)
	assert.Equal(t, "window_ended", args["closeReason"].Value)
	assert.Equal(t, []any{"cyber", "compromised_key"}, args["policyCategories"].Value)
	assert.Equal(t, "api_key_disabled", args["enforcementAction"].Value)
	assert.Equal(t, int64(4), args["flaggedMessageCount"].Value)
	assert.Equal(t, []string{"uprof_a", "uprof_b"}, caseUserProfileIDs(c))
}

func TestComplianceReviewCaseArgsOpen(t *testing.T) {
	// Synthetic: an open case with no enforcement action.
	c := decodeAPI[anthropic.BetaComplianceReviewCase](t, `{
		"id": "rvc_02", "policy_categories": ["benign"], "enforcement_action": null,
		"status": {"type": "open"}, "transcripts": [{"item_id": "msg_1", "user_profile_id": null}],
		"workspace_id": null
	}`)
	args := complianceReviewCaseArgs(c)
	assert.Equal(t, "open", args["status"].Value)
	assert.Nil(t, args["closeReason"].Value)
	assert.Nil(t, args["enforcementAction"].Value)
	assert.Empty(t, caseUserProfileIDs(c))
}

func TestComplianceReviewNoticeArgs(t *testing.T) {
	// Synthetic: a notice with a deadline, then one without.
	n := decodeAPI[anthropic.BetaComplianceReviewNotice](t, `{
		"id": "rvn_01", "case_ids": ["rvc_01"], "kind": {"type": "response_requested"},
		"message": "Please respond.", "respond_by": "2026-11-15T00:00:00Z", "created_at": "2026-11-01T00:00:00Z"
	}`)
	args := complianceReviewNoticeArgs(n)
	assert.Equal(t, "response_requested", args["kind"].Value)
	assert.Equal(t, "Please respond.", args["message"].Value)
	assert.NotNil(t, args["respondBy"].Value)

	open := decodeAPI[anthropic.BetaComplianceReviewNotice](t, `{"id": "rvn_02", "case_ids": [], "kind": {"type": "warning"}, "respond_by": null}`)
	assert.Nil(t, complianceReviewNoticeArgs(open)["respondBy"].Value)
}

func TestNoticesForCase(t *testing.T) {
	notice := func(caseIDs ...string) *mqlClaudeOrganizationComplianceReviewNotice {
		return &mqlClaudeOrganizationComplianceReviewNotice{
			mqlClaudeOrganizationComplianceReviewNoticeInternal: mqlClaudeOrganizationComplianceReviewNoticeInternal{cacheCaseIDs: caseIDs},
		}
	}
	a, b, orgWide := notice("rvc_01"), notice("rvc_02", "rvc_01"), notice()
	// Synthetic: notices naming the case are picked; an org-wide notice is not.
	assert.Equal(t, []any{a, b}, noticesForCase([]any{a, b, orgWide}, "rvc_01"))
	assert.Equal(t, []any{}, noticesForCase([]any{a, orgWide}, "rvc_03"))
}
