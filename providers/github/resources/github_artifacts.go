// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"github.com/google/go-github/v94/github"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/github/connection"
)

type mqlGithubIssueInternal struct {
	cacheOwner string
	cacheRepo  string
}

type mqlGithubIssueArtifactInternal struct {
	cacheCreatedBy *github.User
	cacheUpdatedBy *github.User
}

type mqlGithubMergeRequestArtifactInternal struct {
	cacheCreatedBy *github.User
	cacheUpdatedBy *github.User
}

func (g *mqlGithubIssue) artifacts() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	if g.Number.Error != nil {
		return nil, g.Number.Error
	}
	artifacts, err := collectPages(func(opts *github.ListOptions) ([]*github.IssueArtifact, *github.Response, error) {
		return conn.Client().Issues.ListArtifacts(conn.Context(), g.cacheOwner, g.cacheRepo, int(g.Number.Data),
			&github.IssueArtifactListOptions{ListOptions: *opts})
	})
	if err != nil {
		return unreadList(err, &g.Artifacts, "issue artifacts", g.cacheOwner+"/"+g.cacheRepo)
	}

	res := make([]any, 0, len(artifacts))
	for _, a := range artifacts {
		if a == nil {
			continue
		}
		r, err := CreateResource(g.MqlRuntime, "github.issueArtifact", map[string]*llx.RawData{
			"__id":        llx.StringData("github.issueArtifact/" + strconv.FormatInt(a.ID, 10)),
			"id":          llx.IntData(a.ID),
			"number":      llx.IntData(int64(a.Number)),
			"type":        llx.StringData(a.Type),
			"name":        llx.StringData(a.Name),
			"description": llx.StringData(a.Description),
			"body":        llx.StringData(a.Body),
			"htmlUrl":     llx.StringDataPtr(a.HTMLURL),
			"createdAt":   llx.TimeDataPtr(githubTime(a.CreatedAt)),
			"updatedAt":   llx.TimeDataPtr(githubTime(a.UpdatedAt)),
		})
		if err != nil {
			return nil, err
		}
		artifact := r.(*mqlGithubIssueArtifact)
		artifact.cacheCreatedBy = a.Creator
		artifact.cacheUpdatedBy = a.UpdatedByActor
		res = append(res, r)
	}
	return res, nil
}

func (g *mqlGithubIssueArtifact) createdBy() (*mqlGithubUser, error) {
	return embeddedUser(g.MqlRuntime, g.cacheCreatedBy, &g.CreatedBy)
}

func (g *mqlGithubIssueArtifact) updatedBy() (*mqlGithubUser, error) {
	return embeddedUser(g.MqlRuntime, g.cacheUpdatedBy, &g.UpdatedBy)
}

func (g *mqlGithubMergeRequest) artifacts() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GithubConnection)
	for _, err := range []error{g.Number.Error, g.RepoOwnerLogin.Error, g.RepoName.Error} {
		if err != nil {
			return nil, err
		}
	}
	owner, repo := g.RepoOwnerLogin.Data, g.RepoName.Data
	artifacts, err := collectPages(func(opts *github.ListOptions) ([]*github.PullRequestArtifact, *github.Response, error) {
		return conn.Client().PullRequests.ListArtifacts(conn.Context(), owner, repo, int(g.Number.Data),
			&github.PullRequestArtifactListOptions{ListOptions: *opts})
	})
	if err != nil {
		return unreadList(err, &g.Artifacts, "pull request artifacts", owner+"/"+repo)
	}

	res := make([]any, 0, len(artifacts))
	for _, a := range artifacts {
		if a == nil {
			continue
		}
		r, err := CreateResource(g.MqlRuntime, "github.mergeRequestArtifact", map[string]*llx.RawData{
			"__id":      llx.StringData("github.mergeRequestArtifact/" + strconv.FormatInt(a.ID, 10)),
			"id":        llx.IntData(a.ID),
			"number":    llx.IntData(int64(a.Number)),
			"type":      llx.StringData(a.Type),
			"name":      llx.StringData(a.Name),
			"body":      llx.StringData(a.Body),
			"commitSha": llx.StringDataPtr(a.CommitOID),
			"createdAt": llx.TimeDataPtr(githubTime(a.CreatedAt)),
			"updatedAt": llx.TimeDataPtr(githubTime(a.UpdatedAt)),
		})
		if err != nil {
			return nil, err
		}
		artifact := r.(*mqlGithubMergeRequestArtifact)
		artifact.cacheCreatedBy = artifactActor(&a.Creator)
		artifact.cacheUpdatedBy = artifactActor(a.UpdatedByActor)
		res = append(res, r)
	}
	return res, nil
}

// artifactActor converts the reduced account of a pull request artifact, or
// returns nil when GitHub names nobody.
func artifactActor(a *github.PullRequestArtifactActor) *github.User {
	if a == nil || a.Login == "" {
		return nil
	}
	return &github.User{ID: &a.ID, Login: &a.Login}
}

func (g *mqlGithubMergeRequestArtifact) createdBy() (*mqlGithubUser, error) {
	return embeddedUser(g.MqlRuntime, g.cacheCreatedBy, &g.CreatedBy)
}

func (g *mqlGithubMergeRequestArtifact) updatedBy() (*mqlGithubUser, error) {
	return embeddedUser(g.MqlRuntime, g.cacheUpdatedBy, &g.UpdatedBy)
}
