// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/dockercloud/connection"
)

type mqlDockercloudHubRepositoryInternal struct {
	detailOnce sync.Once
	detail     *connection.RepositoryDetail
	detailErr  error
}

func repositoryID(namespace, name string) string {
	return "dockercloud.hub.repository/" + strings.ToLower(namespace) + "/" + strings.ToLower(name)
}

func listRepositories(runtime *plugin.Runtime, namespace string) ([]any, error) {
	repos, err := conn(runtime).ListRepositories(context.Background(), namespace)
	if err != nil {
		return nil, connection.Classify(err)
	}
	res := make([]any, 0, len(repos))
	for _, repo := range repos {
		ns := repo.Namespace
		if ns == "" {
			ns = namespace
		}
		description := ""
		if repo.Description != nil {
			description = *repo.Description
		}
		repoType := ""
		if repo.RepositoryType != nil {
			repoType = *repo.RepositoryType
		}
		storage := llx.NilData
		if repo.StorageSize != nil {
			storage = llx.IntData(*repo.StorageSize)
		}
		o, err := CreateResource(runtime, "dockercloud.hub.repository", map[string]*llx.RawData{
			"__id":             llx.StringData(repositoryID(ns, repo.Name)),
			"namespace":        llx.StringData(ns),
			"name":             llx.StringData(repo.Name),
			"description":      llx.StringData(description),
			"private":          llx.BoolData(repo.IsPrivate),
			"repositoryType":   llx.StringData(repoType),
			"status":           llx.StringData(strings.ToLower(repo.StatusDescription)),
			"starCount":        llx.IntData(repo.StarCount),
			"pullCount":        llx.IntData(repo.PullCount),
			"storageSizeBytes": storage,
			"createdAt":        timeData(repo.DateRegistered),
			"lastPushedAt":     timeData(repo.LastUpdated),
			"lastModifiedAt":   timeData(repo.LastModified),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, o)
	}
	return res, nil
}

func (r *mqlDockercloudHubRepository) loadDetail() (*connection.RepositoryDetail, error) {
	r.detailOnce.Do(func() {
		r.detail, r.detailErr = conn(r.MqlRuntime).GetRepository(context.Background(), r.Namespace.Data, r.Name.Data)
		r.detailErr = connection.Classify(r.detailErr)
	})
	return r.detail, r.detailErr
}

func (r *mqlDockercloudHubRepository) fullDescription() (string, error) {
	d, err := r.loadDetail()
	if err != nil {
		return "", err
	}
	if d.FullDescription == nil {
		return "", nil
	}
	return *d.FullDescription, nil
}

func (r *mqlDockercloudHubRepository) immutableTagsEnabled() (bool, error) {
	d, err := r.loadDetail()
	if err != nil {
		return false, err
	}
	if d.ImmutableTagsSettings == nil {
		r.ImmutableTagsEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return d.ImmutableTagsSettings.Enabled, nil
}

func (r *mqlDockercloudHubRepository) immutableTagsRules() ([]any, error) {
	d, err := r.loadDetail()
	if err != nil {
		return nil, err
	}
	if d.ImmutableTagsSettings == nil {
		return []any{}, nil
	}
	return strSlice(d.ImmutableTagsSettings.Rules), nil
}

// teamPermissionConcurrency bounds the parallel permission requests made for
// one repository.
const teamPermissionConcurrency = 8

// teamPermissions asks, for each team of the organization, which permission
// it holds on the repository: one request per team, up to
// teamPermissionConcurrency at a time. Docker Hub documents no
// endpoint that lists the teams of a repository or the repositories of a
// team. A personal namespace has no teams.
func (r *mqlDockercloudHubRepository) teamPermissions() ([]any, error) {
	org, err := orgResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if org == nil || !strings.EqualFold(org.Name.Data, r.Namespace.Data) {
		return []any{}, nil
	}
	teams := org.GetTeams()
	if teams.Error != nil {
		return nil, teams.Error
	}

	orgTeams := make([]*mqlDockercloudHubOrganizationTeam, len(teams.Data))
	for i, t := range teams.Data {
		orgTeams[i] = t.(*mqlDockercloudHubOrganizationTeam)
	}
	c := conn(r.MqlRuntime)
	perms, err := fetchConcurrently(orgTeams, teamPermissionConcurrency, func(team *mqlDockercloudHubOrganizationTeam) (*connection.RepositoryTeamPermission, error) {
		return c.GetRepositoryTeamPermission(context.Background(), r.Namespace.Data, r.Name.Data, team.Id.Data)
	})
	if err != nil {
		return nil, connection.Classify(err)
	}

	res := []any{}
	for i, team := range orgTeams {
		perm := perms[i]
		if perm == nil {
			continue
		}
		o, err := CreateResource(r.MqlRuntime, "dockercloud.hub.repository.teamPermission", map[string]*llx.RawData{
			"__id":       llx.StringData(repositoryID(r.Namespace.Data, r.Name.Data) + "/team/" + team.__id),
			"permission": llx.StringData(perm.Permission),
		})
		if err != nil {
			return nil, err
		}
		o.(*mqlDockercloudHubRepositoryTeamPermission).teamRes = team
		res = append(res, o)
	}
	return res, nil
}

type mqlDockercloudHubRepositoryTeamPermissionInternal struct {
	teamRes *mqlDockercloudHubOrganizationTeam
}

func (r *mqlDockercloudHubRepositoryTeamPermission) team() (*mqlDockercloudHubOrganizationTeam, error) {
	if r.teamRes == nil {
		r.Team.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return r.teamRes, nil
}

// fetchConcurrently calls fetch for every item with at most limit calls in
// flight and returns the results in the order of items. It returns the first
// error in item order and makes no further calls once one has failed.
func fetchConcurrently[T, R any](items []T, limit int, fetch func(T) (R, error)) ([]R, error) {
	results := make([]R, len(items))
	errs := make([]error, len(items))
	sem := make(chan struct{}, limit)
	var failed atomic.Bool
	var wg sync.WaitGroup
	for i, item := range items {
		sem <- struct{}{}
		if failed.Load() {
			<-sem
			break
		}
		wg.Add(1)
		go func(i int, item T) {
			defer wg.Done()
			defer func() { <-sem }()
			results[i], errs[i] = fetch(item)
			if errs[i] != nil {
				failed.Store(true)
			}
		}(i, item)
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return results, nil
}
