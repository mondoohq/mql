// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/buildkite/connection"
	"go.mondoo.com/mql/types"
)

type mqlBuildkitePipelineInternal struct {
	cacheClusterID string
}

// pipelineArgs maps a REST pipeline record to the resource's fields.
func pipelineArgs(rec *pipelineRecord) map[string]*llx.RawData {
	providerID := llx.NilData
	settings := map[string]any(nil)
	if rec.Provider != nil {
		providerID = llx.StringData(rec.Provider.ID)
		settings = rec.Provider.Settings
	}
	defaultTimeout, maxTimeout := llx.IntDataPtr(rec.DefaultCommandStepTimeout), llx.IntDataPtr(rec.MaximumCommandStepTimeout)
	return map[string]*llx.RawData{
		"__id":                                 llx.StringData("buildkite.pipeline/" + rec.ID),
		"id":                                   llx.StringData(rec.ID),
		"graphqlId":                            llx.StringData(rec.GraphQLID),
		"name":                                 llx.StringData(rec.Name),
		"slug":                                 llx.StringData(rec.Slug),
		"description":                          llx.StringDataPtr(rec.Description),
		"url":                                  llx.StringData(rec.WebURL),
		"repository":                           llx.StringData(rec.Repository),
		"defaultBranch":                        llx.StringDataPtr(rec.DefaultBranch),
		"branchConfiguration":                  llx.StringDataPtr(rec.BranchConfiguration),
		"visibility":                           llx.StringData(rec.Visibility),
		"tags":                                 llx.ArrayData(strSlice(rec.Tags), types.String),
		"skipIntermediateBuilds":               llx.BoolDataPtr(rec.SkipQueuedBranchBuilds),
		"skipIntermediateBuildsBranchFilter":   llx.StringDataPtr(rec.SkipQueuedBranchBuildsFilter),
		"cancelIntermediateBuilds":             llx.BoolDataPtr(rec.CancelRunningBranchBuilds),
		"cancelIntermediateBuildsBranchFilter": llx.StringDataPtr(rec.CancelRunningBranchBuildsFilter),
		"defaultTimeoutMinutes":                defaultTimeout,
		"maximumTimeoutMinutes":                maxTimeout,
		"repositoryProvider":                   providerID,
		"providerSettings":                     dictOrNil(settings),
		"triggerMode":                          settingString(settings, "trigger_mode"),
		"buildPullRequests":                    settingBool(settings, "build_pull_requests"),
		"buildPullRequestForks":                settingBool(settings, "build_pull_request_forks"),
		"prefixPullRequestForkBranchNames":     settingBool(settings, "prefix_pull_request_fork_branch_names"),
		"buildBranches":                        settingBool(settings, "build_branches"),
		"buildTags":                            settingBool(settings, "build_tags"),
		"pullRequestBranchFilterEnabled":       settingBool(settings, "pull_request_branch_filter_enabled"),
		"pullRequestBranchFilterConfiguration": settingString(settings, "pull_request_branch_filter_configuration"),
		"skipPullRequestBuildsForExistingCommits": settingBool(settings, "skip_pull_request_builds_for_existing_commits"),
		"filterEnabled":       settingBool(settings, "filter_enabled"),
		"filterCondition":     settingString(settings, "filter_condition"),
		"publishCommitStatus": settingBool(settings, "publish_commit_status"),
		"stepCount":           llx.IntData(len(rec.Steps)),
		"stepTypes":           llx.ArrayData(stepTypes(rec.Steps), types.String),
		"createdAt":           llx.TimeDataPtr(rec.CreatedAt),
		"archivedAt":          llx.TimeDataPtr(rec.ArchivedAt),
		"archived":            llx.BoolData(rec.ArchivedAt != nil),
	}
}

func (o *mqlBuildkiteOrganization) pipelines() ([]any, error) {
	c := conn(o.MqlRuntime)
	recs, err := connection.GetPaged[pipelineRecord](context.Background(), c, c.OrgPath("pipelines"))
	if err != nil {
		return nil, connection.Classify(err, "read_pipelines")
	}
	res := make([]any, 0, len(recs))
	for i := range recs {
		r, err := CreateResource(o.MqlRuntime, "buildkite.pipeline", pipelineArgs(&recs[i]))
		if err != nil {
			return nil, err
		}
		p := r.(*mqlBuildkitePipeline)
		if recs[i].ClusterID != nil {
			p.cacheClusterID = *recs[i].ClusterID
		}
		res = append(res, p)
	}
	return res, nil
}

func (p *mqlBuildkitePipeline) cluster() (*mqlBuildkiteCluster, error) {
	if p.cacheClusterID == "" {
		p.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	org, err := organization(p.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cl, err := org.clusterByID(p.cacheClusterID)
	if err != nil {
		return nil, err
	}
	if cl == nil {
		p.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return cl, nil
}

// teams lists the teams with access to the pipeline from the organization's
// pipeline-to-teams index.
func (p *mqlBuildkitePipeline) teams() ([]any, error) {
	org, err := organization(p.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := org.pipelineTeams()
	if err != nil {
		return nil, err
	}
	return listOrEmpty(idx[p.Id.Data]), nil
}

// pipelineTeams maps each pipeline UUID to the team access entries that name
// it. The REST API has no per-pipeline team list, so this reads one pipeline
// list per team the token can see (one paged request each), once per
// organization.
func (o *mqlBuildkiteOrganization) pipelineTeams() (map[string][]any, error) {
	o.pipelineTeamsLock.Lock()
	defer o.pipelineTeamsLock.Unlock()
	if o.pipelineTeamsByID != nil {
		return o.pipelineTeamsByID, nil
	}
	teams := o.GetTeams()
	if teams.Error != nil {
		return nil, teams.Error
	}
	idx := map[string][]any{}
	for _, t := range resourceList[*mqlBuildkiteTeam](teams.Data) {
		tp := t.GetPipelines()
		if tp.Error != nil {
			return nil, tp.Error
		}
		for _, x := range resourceList[*mqlBuildkitePipelineTeam](tp.Data) {
			idx[x.pipelineID] = append(idx[x.pipelineID], x)
		}
	}
	o.pipelineTeamsByID = idx
	return idx, nil
}

type mqlBuildkitePipelineScheduleInternal struct {
	cachePipeline *mqlBuildkitePipeline
}

// schedules reads the pipeline's schedules with one paged request per
// pipeline. Only a query of the schedules field pays it. GraphQL nests
// schedules under each pipeline as their own paged connection, so batching them
// would trade N requests for a two-level cursor walk with no fewer pages for
// an organization with many schedules.
func (p *mqlBuildkitePipeline) schedules() ([]any, error) {
	c := conn(p.MqlRuntime)
	recs, err := connection.GetPaged[scheduleRecord](context.Background(), c, c.OrgPath("pipelines", p.Slug.Data, "schedules"))
	if err != nil {
		return nil, connection.Classify(err, "read_pipelines")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		r, err := CreateResource(p.MqlRuntime, "buildkite.pipelineSchedule", map[string]*llx.RawData{
			"__id":          llx.StringData("buildkite.pipelineSchedule/" + rec.ID),
			"id":            llx.StringData(rec.ID),
			"label":         llx.StringData(rec.Label),
			"cronline":      llx.StringData(rec.Cronline),
			"branch":        llx.StringDataPtr(rec.Branch),
			"commit":        llx.StringDataPtr(rec.Commit),
			"message":       llx.StringDataPtr(rec.Message),
			"envNames":      llx.ArrayData(envNames(rec.Env), types.String),
			"enabled":       llx.BoolData(rec.Enabled),
			"nextBuildAt":   llx.TimeDataPtr(rec.NextBuildAt),
			"failedAt":      llx.TimeDataPtr(rec.FailedAt),
			"failedMessage": llx.StringDataPtr(rec.FailedMessage),
			"createdAt":     llx.TimeDataPtr(rec.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		s := r.(*mqlBuildkitePipelineSchedule)
		s.cachePipeline = p
		res = append(res, s)
	}
	return res, nil
}

func (s *mqlBuildkitePipelineSchedule) pipeline() (*mqlBuildkitePipeline, error) {
	return s.cachePipeline, nil
}
