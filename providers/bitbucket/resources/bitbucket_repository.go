// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/bitbucket/connection"
)

// mqlBitbucketRepositoryInternal caches the identifiers needed to resolve
// this repository's typed project() and workspace() references without
// re-parsing fullName or re-fetching the repository.
type mqlBitbucketRepositoryInternal struct {
	cacheWorkspaceSlug string
	cacheRepoSlug      string
	cacheProjectKey    string // empty when the repository has no project assigned
}

// newMqlBitbucketRepository maps a single API repository to its MQL resource.
func newMqlBitbucketRepository(runtime *plugin.Runtime, r *connection.Repository) (plugin.Resource, error) {
	// Every downstream method (branchRestrictions, deployKeys, project(),
	// workspace()) addresses the API by workspace slug. Without a workspace we
	// would silently pass "" and get 404s or wrong data, so fail loudly here.
	if r.Workspace == nil {
		return nil, fmt.Errorf("bitbucket.repository %q has no workspace", r.FullName)
	}

	// A repository that has never been pushed to has no default branch, so
	// mainBranch stays null rather than reporting an empty branch name.
	var mainBranch *string
	if r.MainBranch != nil {
		mainBranch = &r.MainBranch.Name
	}

	res, err := CreateResource(runtime, "bitbucket.repository", map[string]*llx.RawData{
		"__id":        llx.StringData(r.FullName),
		"id":          llx.StringData(r.UUID),
		"slug":        llx.StringData(r.Slug),
		"fullName":    llx.StringData(r.FullName),
		"name":        llx.StringData(r.Name),
		"description": llx.StringData(r.Description),
		"isPrivate":   llx.BoolDataPtr(r.IsPrivate),
		"forkPolicy":  llx.StringData(r.ForkPolicy),
		"language":    llx.StringData(r.Language),
		"size":        llx.IntData(r.Size),
		"hasIssues":   llx.BoolDataPtr(r.HasIssues),
		"hasWiki":     llx.BoolDataPtr(r.HasWiki),
		"mainBranch":  llx.StringDataPtr(mainBranch),
		"createdOn":   llx.TimeDataPtr(r.CreatedOn),
		"updatedOn":   llx.TimeDataPtr(r.UpdatedOn),
	})
	if err != nil {
		return nil, err
	}

	mqlRepo := res.(*mqlBitbucketRepository)
	mqlRepo.cacheWorkspaceSlug = r.Workspace.Slug
	mqlRepo.cacheRepoSlug = r.Slug
	if r.Project != nil {
		mqlRepo.cacheProjectKey = r.Project.Key
	}
	return res, nil
}

// initBitbucketRepository resolves a repository by its full name
// (workspace/repo-slug) on demand, for typed references
// (branchRestriction.repository, deployKey.repository) and direct lookups
// such as bitbucket.repository(fullName: "acme-corp/api-service").
func initBitbucketRepository(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// fast path: the caller already provided a fully populated resource
	if len(args) > 2 {
		return args, nil, nil
	}

	fullNameArg, ok := args["fullName"]
	if !ok {
		return nil, nil, fmt.Errorf("bitbucket.repository requires a fullName argument")
	}
	fullName, ok := fullNameArg.Value.(string)
	if !ok || fullName == "" {
		return nil, nil, fmt.Errorf("bitbucket.repository requires a valid fullName")
	}

	parts := strings.SplitN(fullName, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, nil, fmt.Errorf("bitbucket.repository fullName %q must be in the form workspace/repo-slug", fullName)
	}
	workspace, repoSlug := parts[0], parts[1]

	conn := runtime.Connection.(*connection.BitbucketConnection)
	r, err := conn.Client().GetRepository(context.Background(), workspace, repoSlug)
	if err != nil {
		return nil, nil, fmt.Errorf("bitbucket.repository with fullName %q not found: %w", fullName, err)
	}

	res, err := newMqlBitbucketRepository(runtime, r)
	if err != nil {
		return nil, nil, err
	}
	return args, res, nil
}

// pipelinesEnabled reads whether Bitbucket Pipelines is enabled on this
// repository. A repository whose Pipelines were never configured answers 404,
// which is a genuine absence and stays null; a refusal is an error.
func (r *mqlBitbucketRepository) pipelinesEnabled() (bool, error) {
	conn := r.MqlRuntime.Connection.(*connection.BitbucketConnection)
	pc, err := conn.Client().GetPipelinesConfig(context.Background(), r.cacheWorkspaceSlug, r.cacheRepoSlug)
	if errors.Is(err, connection.ErrNotFound) {
		r.PipelinesEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if pc.Enabled == nil {
		r.PipelinesEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *pc.Enabled, nil
}

// project resolves the project this repository belongs to, or null when the
// repository has no project assigned.
func (r *mqlBitbucketRepository) project() (*mqlBitbucketProject, error) {
	if r.cacheProjectKey == "" {
		r.Project.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}

	res, err := NewResource(r.MqlRuntime, "bitbucket.project", map[string]*llx.RawData{
		"workspace": llx.StringData(r.cacheWorkspaceSlug),
		"key":       llx.StringData(r.cacheProjectKey),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlBitbucketProject), nil
}

// workspace resolves the workspace that owns this repository.
func (r *mqlBitbucketRepository) workspace() (*mqlBitbucketWorkspace, error) {
	res, err := NewResource(r.MqlRuntime, "bitbucket.workspace", map[string]*llx.RawData{
		"slug": llx.StringData(r.cacheWorkspaceSlug),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlBitbucketWorkspace), nil
}

// branchRestrictions lists every branch restriction rule configured on this
// repository.
func (r *mqlBitbucketRepository) branchRestrictions() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.BitbucketConnection)
	list, err := conn.Client().ListBranchRestrictions(context.Background(), r.cacheWorkspaceSlug, r.cacheRepoSlug)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(list))
	for i := range list {
		res, err := newMqlBitbucketBranchRestriction(r.MqlRuntime, r.FullName.Data, r.cacheWorkspaceSlug, &list[i])
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

// deployKeys lists every deploy key registered on this repository.
func (r *mqlBitbucketRepository) deployKeys() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.BitbucketConnection)
	list, err := conn.Client().ListDeployKeys(context.Background(), r.cacheWorkspaceSlug, r.cacheRepoSlug)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(list))
	for i := range list {
		res, err := newMqlBitbucketDeployKey(r.MqlRuntime, r.FullName.Data, &list[i])
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

// defaultReviewers lists the users required as reviewers on new pull
// requests for this repository.
func (r *mqlBitbucketRepository) defaultReviewers() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.BitbucketConnection)
	list, err := conn.Client().ListDefaultReviewers(context.Background(), r.cacheWorkspaceSlug, r.cacheRepoSlug)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(list))
	for _, u := range list {
		// Bitbucket does not attach a permission level to a default-reviewer
		// assignment, so it is left empty rather than guessed.
		res, err := newMqlBitbucketMember(r.MqlRuntime, u, "")
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

// webhooks lists every webhook configured on this repository.
func (r *mqlBitbucketRepository) webhooks() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.BitbucketConnection)
	list, err := conn.Client().ListRepositoryWebhooks(context.Background(), r.cacheWorkspaceSlug, r.cacheRepoSlug)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(list))
	for i := range list {
		res, err := newMqlBitbucketRepositoryWebhook(r.MqlRuntime, r.FullName.Data, &list[i])
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

// pipelineVariables lists the Pipelines variables defined for this repository.
func (r *mqlBitbucketRepository) pipelineVariables() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.BitbucketConnection)
	list, err := conn.Client().ListRepositoryPipelineVariables(context.Background(), r.cacheWorkspaceSlug, r.cacheRepoSlug)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(list))
	for i := range list {
		res, err := newMqlBitbucketPipelineVariable(r.MqlRuntime, r.FullName.Data, &list[i])
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

// deployments lists every deployment environment configured on this
// repository.
func (r *mqlBitbucketRepository) deployments() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.BitbucketConnection)
	list, err := conn.Client().ListEnvironments(context.Background(), r.cacheWorkspaceSlug, r.cacheRepoSlug)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(list))
	for i := range list {
		res, err := newMqlBitbucketDeployment(r.MqlRuntime, r.FullName.Data, r.cacheWorkspaceSlug, r.cacheRepoSlug, &list[i])
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

// userPermissions lists the users granted an explicit permission on this
// repository together with the permission level.
func (r *mqlBitbucketRepository) userPermissions() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.BitbucketConnection)
	list, err := conn.Client().ListRepositoryUserPermissions(context.Background(), r.cacheWorkspaceSlug, r.cacheRepoSlug)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(list))
	for _, p := range list {
		res, err := newMqlBitbucketMember(r.MqlRuntime, p.User, p.Permission)
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

// groupPermissions lists the groups granted an explicit permission on this
// repository, each carrying the level granted.
func (r *mqlBitbucketRepository) groupPermissions() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.BitbucketConnection)
	list, err := conn.Client().ListRepositoryGroupPermissions(context.Background(), r.cacheWorkspaceSlug, r.cacheRepoSlug)
	if err != nil {
		return nil, err
	}

	all := make([]any, 0, len(list))
	for _, p := range list {
		res, err := newMqlBitbucketGroup(r.MqlRuntime, r.cacheWorkspaceSlug, p.Group.Slug, p.Group.Name, &p.Permission)
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}
