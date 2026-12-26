// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"github.com/google/go-github/v94/github"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/github/connection"
)

type mqlGithubConcurrencyGroupInternal struct {
	cacheOwner string
	cacheRepo  string
}

type mqlGithubConcurrencyGroupMemberInternal struct {
	cacheOwner string
	cacheRepo  string
	cacheRunID int64
}

func (g *mqlGithubRepository) concurrencyGroups() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	owner, repo, err := repoOwnerAndName(g)
	if err != nil {
		return nil, err
	}

	groups, err := collectCursorPages(func(after string) ([]*github.ConcurrencyGroup, *github.Response, error) {
		page, resp, err := conn.Client().Actions.ListConcurrencyGroups(conn.Context(), owner, repo,
			&github.ListCursorOptions{PerPage: paginationPerPage, After: after})
		if err != nil || page == nil {
			return nil, resp, err
		}
		return page.ConcurrencyGroups, resp, nil
	})
	if err != nil {
		return unreadList(err, &g.ConcurrencyGroups, "Actions concurrency groups", owner+"/"+repo)
	}

	res := make([]any, 0, len(groups))
	for _, group := range groups {
		if group == nil {
			continue
		}
		r, err := CreateResource(g.MqlRuntime, "github.concurrencyGroup", map[string]*llx.RawData{
			"__id":           llx.StringData("github.concurrencyGroup/" + owner + "/" + repo + "/" + group.GroupName),
			"name":           llx.StringData(group.GroupName),
			"lastAcquiredAt": llx.TimeDataPtr(githubTime(group.LastAcquiredAt)),
		})
		if err != nil {
			return nil, err
		}
		mqlGroup := r.(*mqlGithubConcurrencyGroup)
		mqlGroup.cacheOwner = owner
		mqlGroup.cacheRepo = repo
		res = append(res, r)
	}
	return res, nil
}

func (g *mqlGithubConcurrencyGroup) members() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	group, _, err := conn.Client().Actions.GetConcurrencyGroup(conn.Context(), g.cacheOwner, g.cacheRepo, g.Name.Data, nil)
	if err != nil {
		return unreadList(err, &g.Members, "Actions concurrency group", g.cacheOwner+"/"+g.cacheRepo)
	}

	res := make([]any, 0, len(group.GroupMembers))
	for _, m := range group.GroupMembers {
		if m == nil {
			continue
		}
		r, err := CreateResource(g.MqlRuntime, "github.concurrencyGroupMember", map[string]*llx.RawData{
			"__id":     llx.StringData(concurrencyGroupMemberID(g.__id, m)),
			"runName":  llx.StringData(m.RunName),
			"jobName":  llx.StringDataPtr(m.JobName),
			"status":   llx.StringData(m.Status),
			"position": llx.IntDataPtr(m.Position),
		})
		if err != nil {
			return nil, err
		}
		member := r.(*mqlGithubConcurrencyGroupMember)
		member.cacheOwner = g.cacheOwner
		member.cacheRepo = g.cacheRepo
		member.cacheRunID = m.RunID
		res = append(res, r)
	}
	return res, nil
}

// concurrencyGroupMemberID keys a member by its run and its job, because
// several jobs of one run can wait for the same group.
func concurrencyGroupMemberID(groupID string, m *github.ConcurrencyGroupMember) string {
	return groupID + "/" + strconv.FormatInt(m.RunID, 10) + "/" + strconv.FormatInt(m.GetJobID(), 10)
}

func (g *mqlGithubConcurrencyGroupMember) run() (*mqlGithubWorkflowRun, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	run, _, err := conn.Client().Actions.GetWorkflowRunByID(conn.Context(), g.cacheOwner, g.cacheRepo, g.cacheRunID)
	if err != nil {
		if err := classifyReadErr(err, "workflow run", g.cacheOwner+"/"+g.cacheRepo); err != nil {
			return nil, err
		}
		g.Run.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlGithubWorkflowRun(g.MqlRuntime, run)
}
