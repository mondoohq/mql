// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: shaped after the REST reference. The organization measured on
// 2026-12-24 had no campaigns.
func TestOrganizationCampaigns(t *testing.T) {
	runtime := runtimeOr404(t, map[string]githubReply{
		"/api/v3/orgs/acme/campaigns": {http.StatusOK, `[
			{"number":3,"name":"SQLi","description":"fix them","state":"open","contact_link":"https://example.com",
			 "created_at":"2026-10-01T00:00:00Z","updated_at":"2026-10-02T00:00:00Z","ends_at":"2026-11-01T00:00:00Z",
			 "managers":[{"id":1,"login":"octocat"}],"team_managers":[{"id":9,"name":"Sec","slug":"sec"}],
			 "alert_stats":{"open_count":5,"closed_count":2,"in_progress_count":0}},
			{"number":4,"description":"","state":"closed","contact_link":null,"closed_at":"2026-10-03T00:00:00Z"}]`},
	})
	org := &mqlGithubOrganization{MqlRuntime: runtime, Login: setValue("acme")}
	campaigns := org.GetCampaigns()
	require.NoError(t, campaigns.Error)
	require.Len(t, campaigns.Data, 2)

	open := campaigns.Data[0].(*mqlGithubCampaign)
	assert.Equal(t, "github.campaign/acme/3", open.MqlID())
	assert.Equal(t, int64(5), open.OpenAlertCount.Data)
	assert.Equal(t, int64(2), open.ClosedAlertCount.Data)
	assert.False(t, open.InProgressAlertCount.IsNull(), "a reported 0 is a count")
	assert.Equal(t, 11, int(open.EndsAt.Data.UTC().Month()))
	assert.True(t, open.ClosedAt.IsNull())
	managers := open.GetManagers()
	require.Len(t, managers.Data, 1)
	assert.Equal(t, "octocat", managers.Data[0].(*mqlGithubUser).Login.Data)
	teams := open.GetTeamManagers()
	require.NoError(t, teams.Error)
	require.Len(t, teams.Data, 1)
	assert.Equal(t, "sec", teams.Data[0].(*mqlGithubTeam).Slug.Data)

	bare := campaigns.Data[1].(*mqlGithubCampaign)
	assert.True(t, bare.ContactLink.IsNull())
	assert.True(t, bare.OpenAlertCount.IsNull(), "unreported counts are unknown, not 0")
	assert.True(t, bare.EndsAt.IsNull(), "an absent date is null, not year 1")
	assert.False(t, bare.ClosedAt.IsNull())
	assert.Empty(t, bare.GetManagers().Data)
}
