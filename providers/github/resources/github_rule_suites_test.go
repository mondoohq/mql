// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	ruleSuitesPath = "/api/v3/repos/o/r/rulesets/rule-suites"

	// Measured: GET /repos/{owner}/{repo}/rulesets/rule-suites on
	// api.github.com, 2026-12-24, with names and ids replaced.
	ruleSuiteList = `[{"id":21,"actor_id":1,"actor_name":"octocat","before_sha":"aaa","after_sha":"bbb",
		"ref":"refs/heads/main","repository_id":5,"repository_name":"r","pushed_at":"2026-12-24T09:41:00-08:00","result":"pass"}]`
)

func TestRepositoryRuleSuites(t *testing.T) {
	runtime := runtimeOr404(t, map[string]githubReply{
		ruleSuitesPath: {http.StatusOK, ruleSuiteList},
		// The first two evaluations are measured on the same day: branch
		// protection names no ruleset, a ruleset gives its id and name.
		// Synthetic: the third names a ruleset that no longer exists, the
		// fourth has no source, and no target returned an evaluation_result.
		ruleSuitesPath + "/21": {http.StatusOK, `{"id":21,"result":"pass","evaluation_result":"fail","rule_evaluations":[
			{"rule_source":{"type":"protected_branch"},"enforcement":"active","result":"pass","rule_type":"deletion"},
			{"rule_source":{"type":"ruleset","id":42,"name":"lock main"},"enforcement":"active","result":"pass","rule_type":"deletion"},
			{"rule_source":{"type":"ruleset","id":99,"name":"gone"},"enforcement":"deleted ruleset","result":"fail","rule_type":"pull_request","details":"needs a review"},
			{"enforcement":"active","result":"pass","rule_type":"creation"}]}`},
		"/api/v3/repos/o/r/rulesets": {http.StatusOK, `[{"id":42,"name":"lock main","enforcement":"active"}]`},
	})
	repo := testServerRepo(runtime)

	suites := repo.GetRuleSuites()
	require.NoError(t, suites.Error)
	require.Len(t, suites.Data, 1)
	suite := suites.Data[0].(*mqlGithubRuleSuite)
	assert.Equal(t, "refs/heads/main", suite.Ref.Data)
	assert.Equal(t, "bbb", suite.AfterSha.Data)
	assert.Equal(t, time.Date(2026, 12, 24, 17, 41, 0, 0, time.UTC), suite.PushedAt.Data.UTC())
	assert.Equal(t, "octocat", suite.GetActor().Data.Login.Data)
	assert.Same(t, repo, suite.GetRepository().Data)
	assert.Equal(t, "fail", suite.GetEvaluationResult().Data)

	evaluations := suite.GetRuleEvaluations()
	require.NoError(t, evaluations.Error)
	require.Len(t, evaluations.Data, 4)
	ids := map[string]bool{}
	for _, e := range evaluations.Data {
		ids[e.(*mqlGithubRuleEvaluation).MqlID()] = true
	}
	assert.Len(t, ids, 4, "two sources can apply the same rule type")

	branchProtection := evaluations.Data[0].(*mqlGithubRuleEvaluation)
	assert.Equal(t, "protected_branch", branchProtection.SourceType.Data)
	assert.True(t, branchProtection.SourceName.IsNull())
	assert.True(t, branchProtection.GetRuleset().IsNull())

	fromRuleset := evaluations.Data[1].(*mqlGithubRuleEvaluation).GetRuleset()
	require.NoError(t, fromRuleset.Error)
	require.NotNil(t, fromRuleset.Data)
	assert.Equal(t, int64(42), fromRuleset.Data.Id.Data)

	deleted := evaluations.Data[2].(*mqlGithubRuleEvaluation)
	assert.Equal(t, "needs a review", deleted.Details.Data)
	assert.Equal(t, "gone", deleted.SourceName.Data)
	assert.True(t, deleted.GetRuleset().IsNull())

	assert.True(t, evaluations.Data[3].(*mqlGithubRuleEvaluation).SourceType.IsNull())
}

// Synthetic: a suite that is gone when its evaluations are read, and a push
// without a user. No target showed either.
func TestRuleSuiteWithoutDetail(t *testing.T) {
	runtime := runtimeOr404(t, map[string]githubReply{
		ruleSuitesPath: {http.StatusOK, `[{"id":22,"result":"bypass"}]`},
	})
	suites := testServerRepo(runtime).GetRuleSuites()
	require.NoError(t, suites.Error)
	require.Len(t, suites.Data, 1)
	suite := suites.Data[0].(*mqlGithubRuleSuite)
	assert.True(t, suite.GetActor().IsNull())
	assert.True(t, suite.PushedAt.IsNull())
	assert.True(t, suite.GetEvaluationResult().IsNull())
	assert.True(t, suite.GetRuleEvaluations().IsNull(), "unread evaluations must not read as none")
}

// Synthetic: the organization list needs GitHub Enterprise, which no target had.
func TestOrganizationRuleSuites(t *testing.T) {
	runtime := runtimeOr404(t, map[string]githubReply{
		"/api/v3/orgs/acme/rulesets/rule-suites":    {http.StatusOK, ruleSuiteList},
		"/api/v3/orgs/acme/rulesets/rule-suites/21": {http.StatusOK, `{"id":21,"rule_evaluations":[{"rule_source":{"type":"ruleset","id":7},"rule_type":"deletion"}]}`},
		"/api/v3/orgs/acme/rulesets":                {http.StatusOK, `[{"id":7,"name":"org rules"}]`},
	})
	org := &mqlGithubOrganization{MqlRuntime: runtime, Login: setValue("acme")}
	suites := org.GetRuleSuites()
	require.NoError(t, suites.Error)
	require.Len(t, suites.Data, 1)
	suite := suites.Data[0].(*mqlGithubRuleSuite)
	assert.True(t, suite.GetRepository().IsNull(), "repository 5 is not readable")
	evaluations := suite.GetRuleEvaluations()
	require.NoError(t, evaluations.Error)
	require.Len(t, evaluations.Data, 1)
	assert.Equal(t, "org rules", evaluations.Data[0].(*mqlGithubRuleEvaluation).GetRuleset().Data.Name.Data)
}
