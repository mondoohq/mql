// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"github.com/google/go-github/v94/github"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/github/connection"
)

type mqlGithubCampaignInternal struct {
	cacheOrgLogin string
	cacheCampaign *github.Campaign
}

func (g *mqlGithubOrganization) campaigns() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	if g.Login.Error != nil {
		return nil, g.Login.Error
	}
	orgLogin := g.Login.Data

	campaigns, err := collectPages(func(opts *github.ListOptions) ([]*github.Campaign, *github.Response, error) {
		return conn.Client().Organizations.ListCampaigns(conn.Context(), orgLogin, &github.ListCampaignsOptions{ListOptions: *opts})
	})
	if err != nil {
		return unreadList(err, &g.Campaigns, "security campaigns", orgLogin)
	}

	res := make([]any, 0, len(campaigns))
	for _, c := range campaigns {
		if c == nil {
			continue
		}
		r, err := CreateResource(g.MqlRuntime, "github.campaign", campaignArgs(orgLogin, c))
		if err != nil {
			return nil, err
		}
		campaign := r.(*mqlGithubCampaign)
		campaign.cacheOrgLogin = orgLogin
		campaign.cacheCampaign = c
		res = append(res, r)
	}
	return res, nil
}

func campaignArgs(orgLogin string, c *github.Campaign) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                 llx.StringData("github.campaign/" + orgLogin + "/" + strconv.FormatInt(c.Number, 10)),
		"number":               llx.IntData(c.Number),
		"name":                 llx.StringDataPtr(c.Name),
		"description":          llx.StringData(c.Description),
		"state":                llx.StringData(c.State),
		"contactLink":          llx.NilData,
		"createdAt":            llx.TimeDataPtr(githubTimeValue(c.CreatedAt)),
		"updatedAt":            llx.TimeDataPtr(githubTimeValue(c.UpdatedAt)),
		"publishedAt":          llx.TimeDataPtr(githubTime(c.PublishedAt)),
		"endsAt":               llx.TimeDataPtr(githubTimeValue(c.EndsAt)),
		"closedAt":             llx.TimeDataPtr(githubTime(c.ClosedAt)),
		"openAlertCount":       llx.NilData,
		"closedAlertCount":     llx.NilData,
		"inProgressAlertCount": llx.NilData,
	}
	if c.ContactLink != "" {
		args["contactLink"] = llx.StringData(c.ContactLink)
	}
	if stats := c.AlertStats; stats != nil {
		args["openAlertCount"] = llx.IntData(int64(stats.OpenCount))
		args["closedAlertCount"] = llx.IntData(int64(stats.ClosedCount))
		args["inProgressAlertCount"] = llx.IntData(int64(stats.InProgressCount))
	}
	return args
}

func (g *mqlGithubCampaign) managers() ([]any, error) {
	return githubUserRefs(g.MqlRuntime, g.cacheCampaign.Managers)
}

func (g *mqlGithubCampaign) teamManagers() ([]any, error) {
	return githubTeamRefs(g.MqlRuntime, g.cacheOrgLogin, g.cacheCampaign.TeamManagers)
}
