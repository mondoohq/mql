// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/google/go-github/v94/github"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Shaped like GET /repos/{owner}/{repo}/rules/branches/{branch} for a default
// branch two rulesets target: an organization ruleset requiring one approval
// and blocking force pushes, and a repository ruleset requiring two approvals,
// code owner review and a status check.
const branchRulesResponse = `[
  {"type": "pull_request", "ruleset_source_type": "Organization", "ruleset_source": "acme", "ruleset_id": 11,
   "parameters": {"required_approving_review_count": 1, "dismiss_stale_reviews_on_push": true, "require_code_owner_review": false, "require_last_push_approval": false, "required_review_thread_resolution": false}},
  {"type": "non_fast_forward", "ruleset_source_type": "Organization", "ruleset_source": "acme", "ruleset_id": 11},
  {"type": "pull_request", "ruleset_source_type": "Repository", "ruleset_source": "acme/web", "ruleset_id": 42,
   "parameters": {"required_approving_review_count": 2, "dismiss_stale_reviews_on_push": false, "require_code_owner_review": true, "require_last_push_approval": false, "required_review_thread_resolution": true}},
  {"type": "required_status_checks", "ruleset_source_type": "Repository", "ruleset_source": "acme/web", "ruleset_id": 42,
   "parameters": {"strict_required_status_checks_policy": true, "required_status_checks": [{"context": "test"}, {"context": "build"}, {"context": "test"}]}},
  {"type": "deletion", "ruleset_source_type": "Repository", "ruleset_source": "acme/web", "ruleset_id": 42}
]`

func TestSummarizeBranchRules(t *testing.T) {
	var rules github.BranchRules
	require.NoError(t, json.Unmarshal([]byte(branchRulesResponse), &rules))
	s := summarizeBranchRules(&rules)

	assert.True(t, s.requiresPullRequest)
	// The strictest ruleset's approval count.
	assert.Equal(t, int64(2), s.requiredApprovingReviewCount)
	assert.True(t, s.requireCodeOwnerReview)
	assert.True(t, s.dismissStaleReviewsOnPush)
	assert.True(t, s.requiredReviewThreadResolution)
	assert.False(t, s.requireLastPushApproval)
	assert.True(t, s.requiresStatusChecks)
	assert.Equal(t, []string{"build", "test"}, s.requiredStatusChecks)
	assert.True(t, s.blocksForcePushes)
	assert.True(t, s.blocksDeletions)
	assert.False(t, s.requiresSignatures)
	assert.False(t, s.requiresLinearHistory)
	assert.False(t, s.restrictsUpdates)
	assert.Equal(t, []int64{11, 42}, s.rulesetIDs)
}

func TestSummarizeBranchRulesWithoutRules(t *testing.T) {
	var rules github.BranchRules
	require.NoError(t, json.Unmarshal([]byte(`[]`), &rules))
	s := summarizeBranchRules(&rules)
	assert.False(t, s.requiresPullRequest)
	assert.Zero(t, s.requiredApprovingReviewCount)
	assert.Empty(t, s.rulesetIDs)
	assert.Equal(t, branchRulesSummary{}, summarizeBranchRules(nil))
}

// The SDK's rule slices hold pointers; a nil entry is skipped, not a panic.
func TestSummarizeBranchRulesSkipsNilEntries(t *testing.T) {
	r := &github.BranchRules{
		PullRequest:           []*github.PullRequestBranchRule{nil},
		RequiredStatusChecks:  []*github.RequiredStatusChecksBranchRule{nil},
		Update:                []*github.UpdateBranchRule{nil},
		RequiredDeployments:   []*github.RequiredDeploymentsBranchRule{nil},
		CodeScanning:          []*github.CodeScanningBranchRule{nil},
		MergeQueue:            []*github.MergeQueueBranchRule{nil},
		RequiredSignatures:    []*github.BranchRuleMetadata{nil},
		RequiredLinearHistory: []*github.BranchRuleMetadata{nil},
		NonFastForward:        []*github.BranchRuleMetadata{nil, {RulesetID: 7}},
		Deletion:              []*github.BranchRuleMetadata{nil},
		CodeQuality:           []*github.CodeQualityBranchRule{nil},
		CodeCoverage:          []*github.CodeCoverageBranchRule{nil},

		LicenseComplianceScanning: []*github.BranchRuleMetadata{nil},
	}
	s := summarizeBranchRules(r)
	assert.False(t, s.requiresPullRequest)
	assert.True(t, s.blocksForcePushes)
	assert.Equal(t, []int64{7}, s.rulesetIDs)
}

func TestSummarizeBranchRulesMergeGates(t *testing.T) {
	summarize := func(raw string) branchRulesSummary {
		var page, all github.BranchRules
		require.NoError(t, json.Unmarshal([]byte(raw), &page))
		appendBranchRules(&all, &page)
		return summarizeBranchRules(&all)
	}

	// Measured: the pull_request parameter as api.github.com returned it for a
	// default branch on 2026-12-24.
	s := summarize(`[{"type": "pull_request", "ruleset_id": 11, "parameters": {"require_extra_approval_for_unattributed_changes": true}}]`)
	assert.True(t, s.requireExtraApprovalForUnattributedChanges)
	assert.Nil(t, s.codeQualitySeverity)
	assert.Nil(t, s.minimumCodeCoverage)

	// Synthetic: two rulesets with different thresholds, where the strictest
	// wins; no target showed these rules.
	s = summarize(`[
		{"type": "code_quality", "ruleset_id": 1, "parameters": {"severity": "warnings"}},
		{"type": "code_quality", "ruleset_id": 2, "parameters": {"severity": "all"}},
		{"type": "code_quality", "ruleset_id": 3, "parameters": {"severity": "errors"}},
		{"type": "code_coverage", "ruleset_id": 4, "parameters": {"minimum_coverage": 80, "max_coverage_drop": 0}},
		{"type": "code_coverage", "ruleset_id": 5, "parameters": {"minimum_coverage": 60.5, "max_coverage_drop": 5}},
		{"type": "code_coverage", "ruleset_id": 6, "parameters": {}},
		{"type": "license_compliance_scanning", "ruleset_id": 7}]`)
	assert.False(t, s.requireExtraApprovalForUnattributedChanges)
	assert.True(t, s.requiresCodeQuality)
	require.NotNil(t, s.codeQualitySeverity)
	assert.Equal(t, "all", *s.codeQualitySeverity)
	assert.True(t, s.requiresCodeCoverage)
	require.NotNil(t, s.minimumCodeCoverage)
	assert.Equal(t, 80.0, *s.minimumCodeCoverage)
	require.NotNil(t, s.maximumCodeCoverageDrop)
	assert.Equal(t, 0.0, *s.maximumCodeCoverageDrop)
	assert.True(t, s.requiresLicenseComplianceScanning)
	assert.Equal(t, []int64{1, 2, 3, 4, 5, 6, 7}, s.rulesetIDs)
}
