// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/github/connection"
)

// ownerOnlySettings are the settings GitHub reports to organization owners only.
var ownerOnlySettings = []string{
	"privateGists", "diskUsage", "collaborators",
	"twoFactorRequirementEnabled",
	"membersCanCreateRepositories", "membersCanCreatePublicRepositories",
	"membersCanCreatePrivateRepositories", "membersCanCreateInternalRepositories",
	"membersCanCreatePages", "membersCanCreatePublicPages", "membersCanCreatePrivatePages",
	"membersCanForkPrivateRepos",
	"dependabotAlertsEnabledForNewRepos", "dependabotSecurityUpdatesEnabledForNewRepos",
	"advancedSecurityEnabledForNewRepos", "secretScanningEnabledForNewRepos",
	"secretScanningPushProtectionEnabledForNewRepos", "secretScanningValidityChecksEnabled",
	"membersCanDeleteRepositories", "membersCanChangeRepoVisibility", "membersCanDeleteIssues",
	"readersCanCreateDiscussions", "webCommitSignoffRequired",
	"membersCanInviteOutsideCollaborators", "dependencyGraphEnabledForNewRepos",
	"membersCanCreateTeams", "membersCanViewDependencyInsights",
}

func TestInitGithubOrganizationSettings(t *testing.T) {
	read := func(t *testing.T, body string) map[string]*llx.RawData {
		runtime := runtimeWithReplies(t, map[string]githubReply{"/api/v3/orgs/acme": {http.StatusOK, body}})
		conn := runtime.Connection.(*connection.GithubConnection)
		conn.Asset().Connections[0].Options["organization"] = "acme"
		args, _, err := initGithubOrganization(runtime, map[string]*llx.RawData{})
		require.NoError(t, err)
		return args
	}

	// Synthetic: the record of a token without owner access, with the fields
	// GitHub documents as visible to everyone.
	t.Run("settings GitHub omits are null", func(t *testing.T) {
		args := read(t, `{"id":1,"login":"acme","is_verified":false,"has_organization_projects":true}`)
		for _, name := range ownerOnlySettings {
			require.Contains(t, args, name)
			assert.Nil(t, args[name].Value, "%s was not reported and must not read as off or 0", name)
		}
		assert.Equal(t, false, args["isVerified"].Value)
		assert.Equal(t, true, args["hasOrganizationProjects"].Value)
	})

	// Synthetic: false and 0 that GitHub does report stay answers.
	t.Run("settings GitHub reports keep their value", func(t *testing.T) {
		args := read(t, `{"id":1,"login":"acme","members_can_fork_private_repositories":false,
			"members_can_change_repo_visibility":true,"secret_scanning_enabled_for_new_repositories":false,"disk_usage":0}`)
		assert.Equal(t, false, args["membersCanForkPrivateRepos"].Value)
		assert.Equal(t, true, args["membersCanChangeRepoVisibility"].Value)
		assert.Equal(t, false, args["secretScanningEnabledForNewRepos"].Value)
		assert.Equal(t, int64(0), args["diskUsage"].Value)
	})
}

// Synthetic: the refusals GitHub documents for these endpoints.
func TestOrganizationListsNotReadable(t *testing.T) {
	type orgList = func(*mqlGithubOrganization) *plugin.TValue[[]any]
	tests := []struct {
		path string
		get  orgList
		// empty is the answer of an organization without entries.
		empty string
		// loud lists have always failed on a 403, with structured errors or not.
		loud bool
	}{
		{"/actions/runners", (*mqlGithubOrganization).GetRunners, `{"total_count":0,"runners":[]}`, false},
		{"/actions/secrets", (*mqlGithubOrganization).GetSecrets, `{"total_count":0,"secrets":[]}`, false},
		{"/actions/variables", (*mqlGithubOrganization).GetVariables, `{"total_count":0,"variables":[]}`, false},
		{"/actions/runner-groups", (*mqlGithubOrganization).GetRunnerGroups, `{"total_count":0,"runner_groups":[]}`, false},
		{"/outside_collaborators", (*mqlGithubOrganization).GetOutsideCollaborators, `[]`, false},
		{"/invitations", (*mqlGithubOrganization).GetPendingInvitations, `[]`, false},
		{"/failed_invitations", (*mqlGithubOrganization).GetFailedInvitations, `[]`, false},
		{"/members", (*mqlGithubOrganization).GetMemberships, `[]`, false},
		{"/hooks", (*mqlGithubOrganization).GetWebhooks, `[]`, true},
		{"/installations", (*mqlGithubOrganization).GetInstallations, `{"total_count":0,"installations":[]}`, true},
		{"/members", (*mqlGithubOrganization).GetMembers, `[]`, true},
		{"/members", (*mqlGithubOrganization).GetOwners, `[]`, true},
		{"/teams", (*mqlGithubOrganization).GetTeams, `[]`, true},
	}
	for _, tc := range tests {
		read := func(t *testing.T, status int, body string) *plugin.TValue[[]any] {
			return tc.get(&mqlGithubOrganization{
				MqlRuntime: runtimeWithReplies(t, map[string]githubReply{"/api/v3/orgs/acme" + tc.path: {status, body}}),
				Login:      setValue("acme"),
			})
		}
		t.Run(tc.path, func(t *testing.T) {
			got := read(t, http.StatusOK, tc.empty)
			require.NoError(t, got.Error)
			assert.False(t, isNull(got), "no entries is an answer")
			assert.Empty(t, got.Data)

			got = read(t, http.StatusNotFound, `{"message":"Not Found"}`)
			require.NoError(t, got.Error)
			assert.True(t, isNull(got), "a list that was not found must not read as empty")

			got = read(t, http.StatusForbidden, `{"message":"Must have admin rights"}`)
			assert.True(t, isNull(got), "a refused list must not read as empty")
			if tc.loud {
				assert.ErrorIs(t, got.Error, llx.ErrForbidden)
			} else {
				assert.NoError(t, got.Error)
			}

			setStructuredErrors(t, true)
			assert.ErrorIs(t, read(t, http.StatusForbidden, `{"message":"Must have admin rights"}`).Error, llx.ErrForbidden)

			assert.Error(t, read(t, http.StatusBadRequest, `{"message":"bad request"}`).Error)
		})
	}
}
