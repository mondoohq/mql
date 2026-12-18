// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	ldapi "github.com/launchdarkly/api-client-go/v27"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProjectsAndEnvironments(t *testing.T) {
	acc := testAccount(t, testRuntime(t))
	projects := acc.GetProjects()
	require.NoError(t, projects.Error)
	require.Len(t, projects.Data, 1)
	project := projects.Data[0].(*mqlLaunchdarklyProject)
	assert.Equal(t, "default", project.Key.Data)
	assert.True(t, project.DefaultClientSideUsingMobileKey.Data)
	assert.False(t, project.DefaultClientSideUsingEnvironmentId.Data)

	envs := project.GetEnvironments()
	require.NoError(t, envs.Error)
	require.Len(t, envs.Data, 2)

	prod := envs.Data[0].(*mqlLaunchdarklyEnvironment)
	assert.True(t, prod.Critical.Data)
	assert.True(t, prod.RequireComments.Data)
	assert.True(t, prod.ConfirmChanges.Data)
	assert.True(t, prod.SecureMode.Data)
	assert.Equal(t, int64(5), prod.DefaultTtlMinutes.Data)
	assert.True(t, prod.ApprovalRequired.Data)
	assert.Equal(t, int64(2), prod.ApprovalMinNumApprovals.Data)
	assert.False(t, prod.ApprovalCanReviewOwnRequest.Data)
	assert.False(t, prod.ApprovalBypassForPendingChanges.IsNull())
	assert.False(t, prod.ApprovalBypassForPendingChanges.Data)
	assert.Equal(t, "launchdarkly", prod.ApprovalServiceKind.Data)
	assert.Equal(t, []any{}, prod.ApprovalRequiredTags.Data)
	assert.True(t, prod.ApprovalAutoApplyApprovedChanges.IsNull())
	segment := prod.ResourceApprovalSettings.Data["segment"].(map[string]any)
	assert.Equal(t, int64(1), segment["minNumApprovals"])
	assert.Equal(t, []any{"prod"}, segment["requiredTags"])
	assert.NotContains(t, segment, "serviceConfig")

	back := prod.GetProject()
	require.NoError(t, back.Error)
	assert.Same(t, project, back.Data)

	// An environment without approval settings reports null, not false: no
	// approval workflow was read, so none can be claimed off.
	test := envs.Data[1].(*mqlLaunchdarklyEnvironment)
	assert.True(t, test.ApprovalRequired.IsNull())
	assert.True(t, test.ApprovalMinNumApprovals.IsNull())
	assert.True(t, test.ApprovalBypassForPendingChanges.IsNull())
	assert.True(t, test.ApprovalRequiredTags.IsNull())
	assert.Equal(t, map[string]any{}, test.ResourceApprovalSettings.Data)
}

func TestFeatureFlags(t *testing.T) {
	acc := testAccount(t, testRuntime(t))
	projects := acc.GetProjects()
	require.NoError(t, projects.Error)
	flags := projects.Data[0].(*mqlLaunchdarklyProject).GetFeatureFlags()
	require.NoError(t, flags.Error)
	require.Len(t, flags.Data, 1)
	flag := flags.Data[0].(*mqlLaunchdarklyFeatureFlag)
	assert.Equal(t, "dark-mode", flag.Key.Data)
	assert.True(t, flag.Temporary.Data)
	assert.False(t, flag.Archived.Data)
	assert.False(t, flag.Deprecated.Data)
	assert.Nil(t, flag.ArchivedAt.Data)

	maintainer := flag.GetMaintainer()
	require.NoError(t, maintainer.Error)
	assert.Equal(t, "m-admin", maintainer.Data.Id.Data)

	team := flag.GetMaintainerTeam()
	require.NoError(t, team.Error)
	assert.Nil(t, team.Data)
}

func TestFlagMaintainers(t *testing.T) {
	id := "m-1"
	key := "platform"
	assert.Equal(t, "m-1", flagMaintainerID(&ldapi.FeatureFlag{MaintainerId: &id}))
	assert.Equal(t, "m-2", flagMaintainerID(&ldapi.FeatureFlag{Maintainer: &ldapi.MemberSummary{Id: "m-2"}}))
	assert.Equal(t, "", flagMaintainerID(&ldapi.FeatureFlag{}))
	assert.Equal(t, "platform", flagMaintainerTeamKey(&ldapi.FeatureFlag{MaintainerTeamKey: &key}))
	assert.Equal(t, "web", flagMaintainerTeamKey(&ldapi.FeatureFlag{MaintainerTeam: &ldapi.MaintainerTeam{Key: "web"}}))
	assert.Equal(t, "", flagMaintainerTeamKey(&ldapi.FeatureFlag{}))
}

func TestFlattenApprovals(t *testing.T) {
	none := flattenApprovals(nil)
	assert.Nil(t, none.required)
	assert.Nil(t, none.requiredApprovalTags)

	auto := true
	got := flattenApprovals(&ldapi.ApprovalSettings{Required: false, MinNumApprovals: 1, AutoApplyApprovedChanges: &auto})
	require.NotNil(t, got.required)
	assert.False(t, *got.required)
	assert.Equal(t, int64(1), *got.minNumApprovals)
	assert.True(t, *got.autoApplyApproved)
	assert.Equal(t, []any{}, got.requiredApprovalTags)
}
