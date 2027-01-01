// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	cloudbuild "cloud.google.com/go/cloudbuild/apiv1/v2"
	"cloud.google.com/go/cloudbuild/apiv1/v2/cloudbuildpb"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"golang.org/x/sync/errgroup"
	cloudbuildrest "google.golang.org/api/cloudbuild/v2"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
)

type mqlGcpProjectCloudBuildServiceInternal struct {
	locationsLock sync.Mutex
	locations     []string
}

// cloudBuildLocations returns the locations Cloud Build offers to the
// project, the global location included. The v1 API has no locations
// endpoint; the v2 one lists the same set.
func (g *mqlGcpProjectCloudBuildService) cloudBuildLocations(ctx context.Context) ([]string, error) {
	g.locationsLock.Lock()
	defer g.locationsLock.Unlock()
	if g.locations != nil {
		return g.locations, nil
	}

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	client, err := conn.Client(cloudbuildrest.CloudPlatformScope)
	if err != nil {
		return nil, err
	}
	svc, err := cloudbuildrest.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}

	locations := []string{}
	err = svc.Projects.Locations.List(fmt.Sprintf("projects/%s", g.ProjectId.Data)).PageSize(100).Pages(ctx, func(page *cloudbuildrest.ListLocationsResponse) error {
		for _, l := range page.Locations {
			locations = append(locations, l.LocationId)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	g.locations = locations
	return locations, nil
}

// listCloudBuildPerLocation runs list in every location and returns the
// results in location order. A location that answers with a "does not apply
// here" error (InvalidArgument for worker pools in the global location,
// PermissionDenied, NotFound) contributes nothing; any other error fails the
// whole listing, so a project is never reported as having no triggers or
// pools because a call failed.
func listCloudBuildPerLocation[T any](ctx context.Context, locations []string, list func(context.Context, string) ([]T, error)) ([]T, error) {
	perLocation := make([][]T, len(locations))
	grp, grpCtx := errgroup.WithContext(ctx)
	grp.SetLimit(10)
	for i, location := range locations {
		grp.Go(func() error {
			items, err := list(grpCtx, location)
			if err != nil {
				if isInapplicable(err) {
					log.Debug().Err(err).Str("location", location).Msg("cloud build: skipping location")
					return nil
				}
				return err
			}
			perLocation[i] = items
			return nil
		})
	}
	if err := grp.Wait(); err != nil {
		return nil, err
	}

	var res []T
	for _, items := range perLocation {
		res = append(res, items...)
	}
	return res, nil
}

type mqlGcpProjectCloudBuildServiceWorkerPoolNetworkConfigInternal struct {
	cachePeeredNetwork string
}

func (g *mqlGcpProject) cloudBuild() (*mqlGcpProjectCloudBuildService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.cloudBuildService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectCloudBuildService), nil
}

func (g *mqlGcpProjectCloudBuildService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/cloudBuildService", g.ProjectId.Data), nil
}

func (g *mqlGcpProjectCloudBuildService) triggers() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(cloudbuild.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := cloudbuild.NewClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	locations, err := g.cloudBuildLocations(ctx)
	if err != nil {
		return nil, err
	}
	// ListBuildTriggers rejects the locations/- wildcard with InvalidArgument,
	// so list every location the API offers, the global one included.
	triggers, err := listCloudBuildPerLocation(ctx, locations, func(ctx context.Context, location string) ([]*cloudbuildpb.BuildTrigger, error) {
		var out []*cloudbuildpb.BuildTrigger
		it := client.ListBuildTriggers(ctx, &cloudbuildpb.ListBuildTriggersRequest{
			Parent:    fmt.Sprintf("projects/%s/locations/%s", projectId, location),
			ProjectId: projectId,
		})
		for {
			trigger, err := it.Next()
			if err == iterator.Done {
				return out, nil
			}
			if err != nil {
				return nil, err
			}
			out = append(out, trigger)
		}
	})
	if err != nil {
		return nil, err
	}

	var res []any
	for _, trigger := range triggers {

		var createTime *time.Time
		if trigger.CreateTime != nil {
			t := trigger.CreateTime.AsTime()
			createTime = &t
		}

		// Convert tags to []any
		tags := make([]any, len(trigger.Tags))
		for i, t := range trigger.Tags {
			tags[i] = t
		}

		// Convert substitutions to map[string]any
		var substitutions map[string]any
		if len(trigger.Substitutions) > 0 {
			substitutions = make(map[string]any, len(trigger.Substitutions))
			for k, v := range trigger.Substitutions {
				substitutions[k] = v
			}
		}

		// Build GitHub events config sub-resource
		github, err := buildTriggerGithubConfig(g.MqlRuntime, trigger.Id, projectId, trigger.GetGithub())
		if err != nil {
			return nil, err
		}

		bitbucketServer, err := buildTriggerBitbucketServerConfig(g.MqlRuntime, trigger.Id, projectId, trigger.GetBitbucketServerTriggerConfig())
		if err != nil {
			return nil, err
		}
		developerConnect, err := buildTriggerDeveloperConnectConfig(g.MqlRuntime, trigger.Id, trigger.GetDeveloperConnectEventConfig())
		if err != nil {
			return nil, err
		}

		// Build Pub/Sub config sub-resource
		pubsubConfig, err := buildTriggerPubsubConfig(g.MqlRuntime, trigger.Id, projectId, trigger.GetPubsubConfig())
		if err != nil {
			return nil, err
		}

		// Build webhook config sub-resource
		webhookConfig, err := buildTriggerWebhookConfig(g.MqlRuntime, trigger.Id, trigger.GetWebhookConfig())
		if err != nil {
			return nil, err
		}

		// Build repository event config sub-resource
		repoEventConfig, err := buildTriggerRepoEventConfig(g.MqlRuntime, trigger.Id, trigger.GetRepositoryEventConfig())
		if err != nil {
			return nil, err
		}

		args := map[string]*llx.RawData{
			"projectId":        llx.StringData(projectId),
			"name":             llx.StringData(trigger.Name),
			"triggerId":        llx.StringData(trigger.Id),
			"description":      llx.StringData(trigger.Description),
			"disabled":         llx.BoolData(trigger.Disabled),
			"tags":             llx.ArrayData(tags, types.String),
			"filename":         llx.StringData(trigger.GetFilename()),
			"filter":           llx.StringData(trigger.Filter),
			"substitutions":    llx.MapData(substitutions, types.String),
			"createTime":       llx.TimeDataPtr(createTime),
			"includeBuildLogs": llx.StringData(trigger.IncludeBuildLogs.String()),
			"eventType":        llx.StringData(trigger.EventType.String()),
		}
		flattenCloudBuildTriggerDefinition(trigger).addTo(args)
		if github != nil {
			args["github"] = llx.ResourceData(github, "gcp.project.cloudBuildService.trigger.githubEventsConfig")
		}
		if bitbucketServer != nil {
			args["bitbucketServer"] = llx.ResourceData(bitbucketServer, "gcp.project.cloudBuildService.trigger.bitbucketServerEventsConfig")
		}
		if developerConnect != nil {
			args["developerConnect"] = llx.ResourceData(developerConnect, "gcp.project.cloudBuildService.trigger.developerConnectEventConfig")
		}
		if pubsubConfig != nil {
			args["pubsubConfig"] = llx.ResourceData(pubsubConfig, "gcp.project.cloudBuildService.trigger.pubsubConfig")
		}
		if webhookConfig != nil {
			args["webhookConfig"] = llx.ResourceData(webhookConfig, "gcp.project.cloudBuildService.trigger.webhookConfig")
		}
		if repoEventConfig != nil {
			args["repositoryEventConfig"] = llx.ResourceData(repoEventConfig, "gcp.project.cloudBuildService.trigger.repositoryEventConfig")
		}

		mqlTrigger, err := CreateResource(g.MqlRuntime, "gcp.project.cloudBuildService.trigger", args)
		if err != nil {
			return nil, err
		}

		// Populate Internal struct cache and set null state for absent sub-resources
		t := mqlTrigger.(*mqlGcpProjectCloudBuildServiceTrigger)
		t.cacheServiceAccount = trigger.ServiceAccount
		if github == nil {
			t.Github.State = plugin.StateIsNull | plugin.StateIsSet
		}
		if bitbucketServer == nil {
			t.BitbucketServer.State = plugin.StateIsNull | plugin.StateIsSet
		}
		if developerConnect == nil {
			t.DeveloperConnect.State = plugin.StateIsNull | plugin.StateIsSet
		}
		if pubsubConfig == nil {
			t.PubsubConfig.State = plugin.StateIsNull | plugin.StateIsSet
		}
		if webhookConfig == nil {
			t.WebhookConfig.State = plugin.StateIsNull | plugin.StateIsSet
		}
		if repoEventConfig == nil {
			t.RepositoryEventConfig.State = plugin.StateIsNull | plugin.StateIsSet
		}

		res = append(res, mqlTrigger)
	}

	return res, nil
}

func (g *mqlGcpProjectCloudBuildServiceTrigger) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	// BuildTrigger.Name is user-assigned, optional, and unique only within a
	// project; Id is the service-generated unique identifier. Keying on the
	// name aliased same-named triggers across projects (and collapsed every
	// unnamed, Terraform-created trigger onto one row).
	if g.TriggerId.Error != nil {
		return "", g.TriggerId.Error
	}
	return fmt.Sprintf("gcp.project/%s/cloudBuildService.trigger/%s", g.ProjectId.Data, g.TriggerId.Data), nil
}

// cloudBuildTriggerDefinition is what a trigger says about the build it
// starts: the approval gate, the file filters, where the build configuration
// comes from, and the structure of an inline build. Fields the trigger does
// not set stay nil so they read as null.
//
// An inline build can carry credentials in step environment values, step
// arguments, scripts and substitution values. None of those are kept here:
// only step structure and the names of variables and substitutions.
type cloudBuildTriggerDefinition struct {
	approvalRequired          bool
	includedFiles             []any
	ignoredFiles              []any
	buildDefinitionType       *string
	gitFileSource             map[string]any
	sourceToBuild             map[string]any
	inlineBuildSteps          []any
	inlineBuildSubstitutions  []any
	inlineBuildUsesSecrets    *bool
	usesDefaultServiceAccount *bool
}

func flattenCloudBuildTriggerDefinition(trigger *cloudbuildpb.BuildTrigger) cloudBuildTriggerDefinition {
	d := cloudBuildTriggerDefinition{
		// A trigger without an approval configuration starts builds without
		// approval, so the absent message is a measured false.
		approvalRequired: trigger.GetApprovalConfig().GetApprovalRequired(),
		includedFiles:    convert.SliceAnyToInterface(trigger.GetIncludedFiles()),
		ignoredFiles:     convert.SliceAnyToInterface(trigger.GetIgnoredFiles()),
	}

	var build *cloudbuildpb.Build
	switch tmpl := trigger.GetBuildTemplate().(type) {
	case *cloudbuildpb.BuildTrigger_Build:
		d.buildDefinitionType = new("INLINE")
		build = tmpl.Build
	case *cloudbuildpb.BuildTrigger_Filename:
		d.buildDefinitionType = new("FILENAME")
	case *cloudbuildpb.BuildTrigger_GitFileSource:
		d.buildDefinitionType = new("GIT_FILE_SOURCE")
		d.gitFileSource = cloudBuildGitFileSourceDict(tmpl.GitFileSource)
	case *cloudbuildpb.BuildTrigger_Autodetect:
		d.buildDefinitionType = new("AUTODETECT")
	}
	d.sourceToBuild = cloudBuildGitRepoSourceDict(trigger.GetSourceToBuild())

	if build != nil {
		d.inlineBuildSteps = cloudBuildInlineSteps(build.GetSteps())
		names := make([]string, 0, len(build.GetSubstitutions()))
		for k := range build.GetSubstitutions() {
			names = append(names, k)
		}
		sort.Strings(names)
		d.inlineBuildSubstitutions = convert.SliceAnyToInterface(names)
		d.inlineBuildUsesSecrets = new(cloudBuildUsesSecrets(build))
	}

	switch {
	case trigger.GetServiceAccount() != "":
		d.usesDefaultServiceAccount = new(false)
	case build.GetServiceAccount() != "":
		// The inline build names a service account while the trigger names
		// none. Which of the two the build runs as is not stated by the
		// trigger record, so this stays null instead of guessing.
	default:
		d.usesDefaultServiceAccount = new(true)
	}
	return d
}

func (d cloudBuildTriggerDefinition) addTo(args map[string]*llx.RawData) {
	args["approvalRequired"] = llx.BoolData(d.approvalRequired)
	args["includedFiles"] = llx.ArrayData(d.includedFiles, types.String)
	args["ignoredFiles"] = llx.ArrayData(d.ignoredFiles, types.String)
	args["buildDefinitionType"] = llx.StringDataPtr(d.buildDefinitionType)
	args["usesDefaultServiceAccount"] = llx.BoolDataPtr(d.usesDefaultServiceAccount)
	args["inlineBuildUsesSecrets"] = llx.BoolDataPtr(d.inlineBuildUsesSecrets)
	args["gitFileSource"] = cloudBuildDictOrNull(d.gitFileSource)
	args["sourceToBuild"] = cloudBuildDictOrNull(d.sourceToBuild)
	args["inlineBuildSteps"] = cloudBuildArrayOrNull(d.inlineBuildSteps, types.Dict)
	args["inlineBuildSubstitutionNames"] = cloudBuildArrayOrNull(d.inlineBuildSubstitutions, types.String)
}

func cloudBuildDictOrNull(m map[string]any) *llx.RawData {
	if m == nil {
		return &llx.RawData{Type: types.Dict}
	}
	return llx.DictData(m)
}

func cloudBuildArrayOrNull(a []any, typ types.Type) *llx.RawData {
	if a == nil {
		return &llx.RawData{Type: types.Array(typ)}
	}
	return llx.ArrayData(a, typ)
}

func cloudBuildGitFileSourceDict(src *cloudbuildpb.GitFileSource) map[string]any {
	if src == nil {
		return nil
	}
	m := map[string]any{"repoType": src.GetRepoType().String()}
	setIfNotEmpty(m, "path", src.GetPath())
	setIfNotEmpty(m, "uri", src.GetUri())
	setIfNotEmpty(m, "revision", src.GetRevision())
	setIfNotEmpty(m, "repository", src.GetRepository())
	setIfNotEmpty(m, "githubEnterpriseConfig", src.GetGithubEnterpriseConfig())
	setIfNotEmpty(m, "bitbucketServerConfig", src.GetBitbucketServerConfig())
	return m
}

func cloudBuildGitRepoSourceDict(src *cloudbuildpb.GitRepoSource) map[string]any {
	if src == nil {
		return nil
	}
	m := map[string]any{"repoType": src.GetRepoType().String()}
	setIfNotEmpty(m, "uri", src.GetUri())
	setIfNotEmpty(m, "ref", src.GetRef())
	setIfNotEmpty(m, "repository", src.GetRepository())
	setIfNotEmpty(m, "githubEnterpriseConfig", src.GetGithubEnterpriseConfig())
	setIfNotEmpty(m, "bitbucketServerConfig", src.GetBitbucketServerConfig())
	return m
}

// cloudBuildInlineSteps describes the steps of an inline build without their
// values: environment entries are reduced to the variable name, and the
// arguments and the script are reported only as present or not.
func cloudBuildInlineSteps(steps []*cloudbuildpb.BuildStep) []any {
	res := make([]any, 0, len(steps))
	for _, step := range steps {
		if step == nil {
			continue
		}
		m := map[string]any{
			"name":         step.GetName(),
			"envNames":     convert.SliceAnyToInterface(cloudBuildEnvNames(step.GetEnv())),
			"secretEnv":    convert.SliceAnyToInterface(step.GetSecretEnv()),
			"waitFor":      convert.SliceAnyToInterface(step.GetWaitFor()),
			"hasArgs":      len(step.GetArgs()) > 0,
			"hasScript":    step.GetScript() != "",
			"allowFailure": step.GetAllowFailure(),
		}
		setIfNotEmpty(m, "id", step.GetId())
		setIfNotEmpty(m, "entrypoint", step.GetEntrypoint())
		setIfNotEmpty(m, "dir", step.GetDir())
		res = append(res, m)
	}
	return res
}

// cloudBuildEnvNames returns the variable names of KEY=VALUE entries, never
// the values.
func cloudBuildEnvNames(env []string) []string {
	names := make([]string, 0, len(env))
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		names = append(names, name)
	}
	return names
}

// cloudBuildUsesSecrets reports whether an inline build is given secrets:
// Secret Manager or inline KMS secrets, legacy KMS secrets, or a secret
// environment variable on a step or on all steps.
func cloudBuildUsesSecrets(build *cloudbuildpb.Build) bool {
	if len(build.GetSecrets()) > 0 ||
		len(build.GetAvailableSecrets().GetSecretManager()) > 0 ||
		len(build.GetAvailableSecrets().GetInline()) > 0 ||
		len(build.GetOptions().GetSecretEnv()) > 0 {
		return true
	}
	for _, step := range build.GetSteps() {
		if len(step.GetSecretEnv()) > 0 {
			return true
		}
	}
	return false
}

type mqlGcpProjectCloudBuildServiceTriggerInternal struct {
	cacheServiceAccount string
}

func (g *mqlGcpProjectCloudBuildServiceTrigger) iamServiceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	sa := g.cacheServiceAccount
	if sa == "" {
		g.IamServiceAccount.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	// Extract email from resource name: projects/{project}/serviceAccounts/{email}
	email := sa
	if _, after, ok := strings.CutLast(sa, "/"); ok {
		email = after
	}
	res, err := NewResource(g.MqlRuntime, "gcp.project.iamService.serviceAccount", map[string]*llx.RawData{
		"email":     llx.StringData(email),
		"projectId": llx.StringData(g.ProjectId.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectIamServiceServiceAccount), nil
}

func buildTriggerGithubConfig(runtime *plugin.Runtime, parentName string, projectId string, cfg *cloudbuildpb.GitHubEventsConfig) (*mqlGcpProjectCloudBuildServiceTriggerGithubEventsConfig, error) {
	if cfg == nil {
		return nil, nil
	}

	pushDict, err := protoToDict(cfg.GetPush())
	if err != nil {
		return nil, err
	}
	prDict, err := protoToDict(cfg.GetPullRequest())
	if err != nil {
		return nil, err
	}

	res, err := CreateResource(runtime, "gcp.project.cloudBuildService.trigger.githubEventsConfig", map[string]*llx.RawData{
		"id":             llx.StringData(parentName + "/github"),
		"owner":          llx.StringData(cfg.Owner),
		"name":           llx.StringData(cfg.Name),
		"installationId": llx.IntData(cfg.InstallationId),
		"push":           llx.DictData(pushDict),
		"pullRequest":    llx.DictData(prDict),
	})
	if err != nil {
		return nil, err
	}
	gc := res.(*mqlGcpProjectCloudBuildServiceTriggerGithubEventsConfig)
	gc.cacheProjectId = projectId
	gc.cacheEnterpriseConfigName = cfg.EnterpriseConfigResourceName
	return gc, nil
}

type mqlGcpProjectCloudBuildServiceTriggerGithubEventsConfigInternal struct {
	cacheProjectId            string
	cacheEnterpriseConfigName string
}

func (g *mqlGcpProjectCloudBuildServiceTriggerGithubEventsConfig) id() (string, error) {
	if g.Id.Error != nil {
		return "", g.Id.Error
	}
	return g.Id.Data, nil
}

// cloudBuildEventFilter is the push or pull-request filter of a trigger
// event source, flattened. Fields of the event kind that is not set stay nil
// and read as null.
type cloudBuildEventFilter struct {
	pushBranch                *string
	pushTag                   *string
	pushInvertRegex           *bool
	pullRequestBranch         *string
	pullRequestCommentControl *string
	pullRequestInvertRegex    *bool
}

// flattenCloudBuildEventFilter flattens the event oneof of a Bitbucket Server
// or Developer Connect trigger. At most one of push and pullRequest is set.
func flattenCloudBuildEventFilter(push *cloudbuildpb.PushFilter, pullRequest *cloudbuildpb.PullRequestFilter) cloudBuildEventFilter {
	var f cloudBuildEventFilter
	if push != nil {
		invert := push.GetInvertRegex()
		f.pushInvertRegex = &invert
		switch ref := push.GetGitRef().(type) {
		case *cloudbuildpb.PushFilter_Branch:
			b := ref.Branch
			f.pushBranch = &b
		case *cloudbuildpb.PushFilter_Tag:
			t := ref.Tag
			f.pushTag = &t
		}
	}
	if pullRequest != nil {
		invert := pullRequest.GetInvertRegex()
		f.pullRequestInvertRegex = &invert
		cc := pullRequest.GetCommentControl().String()
		f.pullRequestCommentControl = &cc
		if ref, ok := pullRequest.GetGitRef().(*cloudbuildpb.PullRequestFilter_Branch); ok {
			b := ref.Branch
			f.pullRequestBranch = &b
		}
	}
	return f
}

// addTo sets the filter fields on the arguments of a trigger event source.
func (f cloudBuildEventFilter) addTo(args map[string]*llx.RawData) {
	args["pushBranch"] = llx.StringDataPtr(f.pushBranch)
	args["pushTag"] = llx.StringDataPtr(f.pushTag)
	args["pushInvertRegex"] = llx.BoolDataPtr(f.pushInvertRegex)
	args["pullRequestBranch"] = llx.StringDataPtr(f.pullRequestBranch)
	args["pullRequestCommentControl"] = llx.StringDataPtr(f.pullRequestCommentControl)
	args["pullRequestInvertRegex"] = llx.BoolDataPtr(f.pullRequestInvertRegex)
}

// bitbucketServerTriggerConfigName returns the host connection a Bitbucket
// Server trigger names, falling back to the name of the connection the API
// embeds in the response.
func bitbucketServerTriggerConfigName(cfg *cloudbuildpb.BitbucketServerTriggerConfig) string {
	if name := cfg.GetBitbucketServerConfigResource(); name != "" {
		return name
	}
	return cfg.GetBitbucketServerConfig().GetName()
}

func buildTriggerBitbucketServerConfig(runtime *plugin.Runtime, parentName string, projectId string, cfg *cloudbuildpb.BitbucketServerTriggerConfig) (*mqlGcpProjectCloudBuildServiceTriggerBitbucketServerEventsConfig, error) {
	if cfg == nil {
		return nil, nil
	}
	args := map[string]*llx.RawData{
		"__id":       llx.StringData(parentName + "/bitbucketServer"),
		"projectKey": llx.StringData(cfg.GetProjectKey()),
		"repoSlug":   llx.StringData(cfg.GetRepoSlug()),
	}
	flattenCloudBuildEventFilter(cfg.GetPush(), cfg.GetPullRequest()).addTo(args)
	res, err := CreateResource(runtime, "gcp.project.cloudBuildService.trigger.bitbucketServerEventsConfig", args)
	if err != nil {
		return nil, err
	}
	bc := res.(*mqlGcpProjectCloudBuildServiceTriggerBitbucketServerEventsConfig)
	bc.cacheProjectId = projectId
	bc.cacheConfigName = bitbucketServerTriggerConfigName(cfg)
	return bc, nil
}

type mqlGcpProjectCloudBuildServiceTriggerBitbucketServerEventsConfigInternal struct {
	cacheProjectId  string
	cacheConfigName string
}

func buildTriggerDeveloperConnectConfig(runtime *plugin.Runtime, parentName string, cfg *cloudbuildpb.DeveloperConnectEventConfig) (*mqlGcpProjectCloudBuildServiceTriggerDeveloperConnectEventConfig, error) {
	if cfg == nil {
		return nil, nil
	}
	args := map[string]*llx.RawData{
		"__id":                  llx.StringData(parentName + "/developerConnect"),
		"gitRepositoryLink":     llx.StringData(cfg.GetGitRepositoryLink()),
		"gitRepositoryLinkType": llx.StringData(cfg.GetGitRepositoryLinkType().String()),
	}
	flattenCloudBuildEventFilter(cfg.GetPush(), cfg.GetPullRequest()).addTo(args)
	res, err := CreateResource(runtime, "gcp.project.cloudBuildService.trigger.developerConnectEventConfig", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectCloudBuildServiceTriggerDeveloperConnectEventConfig), nil
}

func buildTriggerPubsubConfig(runtime *plugin.Runtime, parentName string, projectId string, cfg *cloudbuildpb.PubsubConfig) (*mqlGcpProjectCloudBuildServiceTriggerPubsubConfig, error) {
	if cfg == nil {
		return nil, nil
	}

	res, err := CreateResource(runtime, "gcp.project.cloudBuildService.trigger.pubsubConfig", map[string]*llx.RawData{
		"id":                  llx.StringData(parentName + "/pubsubConfig"),
		"topic":               llx.StringData(cfg.Topic),
		"subscription":        llx.StringData(cfg.Subscription),
		"serviceAccountEmail": llx.StringData(cfg.ServiceAccountEmail),
		"state":               llx.StringData(cfg.State.String()),
	})
	if err != nil {
		return nil, err
	}

	// Populate Internal struct cache for cross-reference
	pc := res.(*mqlGcpProjectCloudBuildServiceTriggerPubsubConfig)
	pc.cacheTopic = cfg.Topic
	pc.cacheProjectId = projectId

	return pc, nil
}

func (g *mqlGcpProjectCloudBuildServiceTriggerPubsubConfig) id() (string, error) {
	if g.Id.Error != nil {
		return "", g.Id.Error
	}
	return g.Id.Data, nil
}

type mqlGcpProjectCloudBuildServiceTriggerPubsubConfigInternal struct {
	cacheTopic     string
	cacheProjectId string
}

func (g *mqlGcpProjectCloudBuildServiceTriggerPubsubConfig) pubsubTopic() (*mqlGcpProjectPubsubServiceTopic, error) {
	ref, err := resolvePubsubTopicRef(g.MqlRuntime, g.cacheTopic, "")
	if err != nil {
		return nil, err
	}
	if ref == nil {
		g.PubsubTopic.State = plugin.StateIsNull | plugin.StateIsSet
	}
	return ref, nil
}

func (g *mqlGcpProjectCloudBuildServiceTriggerPubsubConfig) serviceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	if g.ServiceAccountEmail.Error != nil {
		return nil, g.ServiceAccountEmail.Error
	}
	email := g.ServiceAccountEmail.Data
	if email == "" {
		g.ServiceAccount.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(g.MqlRuntime, "gcp.project.iamService.serviceAccount",
		map[string]*llx.RawData{
			"email":     llx.StringData(email),
			"projectId": llx.StringData(g.cacheProjectId),
		})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectIamServiceServiceAccount), nil
}

func buildTriggerWebhookConfig(runtime *plugin.Runtime, parentName string, cfg *cloudbuildpb.WebhookConfig) (*mqlGcpProjectCloudBuildServiceTriggerWebhookConfig, error) {
	if cfg == nil {
		return nil, nil
	}

	res, err := CreateResource(runtime, "gcp.project.cloudBuildService.trigger.webhookConfig", map[string]*llx.RawData{
		"id":    llx.StringData(parentName + "/webhookConfig"),
		"state": llx.StringData(cfg.State.String()),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectCloudBuildServiceTriggerWebhookConfig), nil
}

func (g *mqlGcpProjectCloudBuildServiceTriggerWebhookConfig) id() (string, error) {
	if g.Id.Error != nil {
		return "", g.Id.Error
	}
	return g.Id.Data, nil
}

func buildTriggerRepoEventConfig(runtime *plugin.Runtime, parentName string, cfg *cloudbuildpb.RepositoryEventConfig) (*mqlGcpProjectCloudBuildServiceTriggerRepositoryEventConfig, error) {
	if cfg == nil {
		return nil, nil
	}

	pushDict, err := protoToDict(cfg.GetPush())
	if err != nil {
		return nil, err
	}
	prDict, err := protoToDict(cfg.GetPullRequest())
	if err != nil {
		return nil, err
	}

	res, err := CreateResource(runtime, "gcp.project.cloudBuildService.trigger.repositoryEventConfig", map[string]*llx.RawData{
		"id":             llx.StringData(parentName + "/repositoryEventConfig"),
		"repository":     llx.StringData(cfg.Repository),
		"repositoryType": llx.StringData(cfg.RepositoryType.String()),
		"push":           llx.DictData(pushDict),
		"pullRequest":    llx.DictData(prDict),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectCloudBuildServiceTriggerRepositoryEventConfig), nil
}

func (g *mqlGcpProjectCloudBuildServiceTriggerRepositoryEventConfig) id() (string, error) {
	if g.Id.Error != nil {
		return "", g.Id.Error
	}
	return g.Id.Data, nil
}

func (g *mqlGcpProjectCloudBuildService) workerPools() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(cloudbuild.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := cloudbuild.NewClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	locations, err := g.cloudBuildLocations(ctx)
	if err != nil {
		return nil, err
	}
	// ListWorkerPools rejects the locations/- wildcard with InvalidArgument, so
	// list every location. The global location has no worker pools and answers
	// InvalidArgument as well; listCloudBuildPerLocation skips it.
	pools, err := listCloudBuildPerLocation(ctx, locations, func(ctx context.Context, location string) ([]*cloudbuildpb.WorkerPool, error) {
		var out []*cloudbuildpb.WorkerPool
		it := client.ListWorkerPools(ctx, &cloudbuildpb.ListWorkerPoolsRequest{
			Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location),
		})
		for {
			wp, err := it.Next()
			if err == iterator.Done {
				return out, nil
			}
			if err != nil {
				return nil, err
			}
			out = append(out, wp)
		}
	})
	if err != nil {
		return nil, err
	}

	var res []any
	for _, wp := range pools {

		var createTime, updateTime *time.Time
		if wp.CreateTime != nil {
			t := wp.CreateTime.AsTime()
			createTime = &t
		}
		if wp.UpdateTime != nil {
			t := wp.UpdateTime.AsTime()
			updateTime = &t
		}

		var annotations map[string]any
		if len(wp.Annotations) > 0 {
			annotations = make(map[string]any, len(wp.Annotations))
			for k, v := range wp.Annotations {
				annotations[k] = v
			}
		}

		workerConfig, err := buildWorkerPoolWorkerConfig(g.MqlRuntime, wp.Name, wp.GetPrivatePoolV1Config())
		if err != nil {
			return nil, err
		}

		networkConfig, err := buildWorkerPoolNetworkConfig(g.MqlRuntime, wp.Name, wp.GetPrivatePoolV1Config())
		if err != nil {
			return nil, err
		}

		wpArgs := map[string]*llx.RawData{
			"projectId":   llx.StringData(projectId),
			"name":        llx.StringData(wp.Name),
			"displayName": llx.StringData(wp.DisplayName),
			"state":       llx.StringData(wp.State.String()),
			"annotations": llx.MapData(annotations, types.String),
			"createTime":  llx.TimeDataPtr(createTime),
			"updateTime":  llx.TimeDataPtr(updateTime),
		}
		if workerConfig != nil {
			wpArgs["workerConfig"] = llx.ResourceData(workerConfig, "gcp.project.cloudBuildService.workerPool.workerConfig")
		}
		if networkConfig != nil {
			wpArgs["networkConfig"] = llx.ResourceData(networkConfig, "gcp.project.cloudBuildService.workerPool.networkConfig")
		}

		mqlWP, err := CreateResource(g.MqlRuntime, "gcp.project.cloudBuildService.workerPool", wpArgs)
		if err != nil {
			return nil, err
		}
		wpRes := mqlWP.(*mqlGcpProjectCloudBuildServiceWorkerPool)
		if workerConfig == nil {
			wpRes.WorkerConfig.State = plugin.StateIsNull | plugin.StateIsSet
		}
		if networkConfig == nil {
			wpRes.NetworkConfig.State = plugin.StateIsNull | plugin.StateIsSet
		}
		res = append(res, mqlWP)
	}

	return res, nil
}

func (g *mqlGcpProjectCloudBuildServiceWorkerPool) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	if g.Name.Error != nil {
		return "", g.Name.Error
	}
	return fmt.Sprintf("gcp.project/%s/cloudBuildService.workerPool/%s", g.ProjectId.Data, g.Name.Data), nil
}

func buildWorkerPoolWorkerConfig(runtime *plugin.Runtime, parentName string, cfg *cloudbuildpb.PrivatePoolV1Config) (*mqlGcpProjectCloudBuildServiceWorkerPoolWorkerConfig, error) {
	if cfg == nil || cfg.WorkerConfig == nil {
		return nil, nil
	}
	wc := cfg.WorkerConfig
	res, err := CreateResource(runtime, "gcp.project.cloudBuildService.workerPool.workerConfig", map[string]*llx.RawData{
		"id":                         llx.StringData(parentName + "/workerConfig"),
		"machineType":                llx.StringData(wc.MachineType),
		"diskSizeGb":                 llx.IntData(wc.DiskSizeGb),
		"enableNestedVirtualization": llx.BoolDataPtr(wc.EnableNestedVirtualization),
		"rankedMachineSeries":        llx.ArrayData(machineSeriesNames(wc.RankedMachineSeries), types.String),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectCloudBuildServiceWorkerPoolWorkerConfig), nil
}

// machineSeriesNames returns the enum names of a ranked machine series list,
// keeping its order.
func machineSeriesNames(series []cloudbuildpb.MachineSeries) []any {
	res := make([]any, 0, len(series))
	for _, s := range series {
		res = append(res, s.String())
	}
	return res
}

func (g *mqlGcpProjectCloudBuildServiceWorkerPoolWorkerConfig) id() (string, error) {
	if g.Id.Error != nil {
		return "", g.Id.Error
	}
	return g.Id.Data, nil
}

func buildWorkerPoolNetworkConfig(runtime *plugin.Runtime, parentName string, cfg *cloudbuildpb.PrivatePoolV1Config) (*mqlGcpProjectCloudBuildServiceWorkerPoolNetworkConfig, error) {
	if cfg == nil || cfg.NetworkConfig == nil {
		return nil, nil
	}
	nc := cfg.NetworkConfig
	res, err := CreateResource(runtime, "gcp.project.cloudBuildService.workerPool.networkConfig", map[string]*llx.RawData{
		"id":                   llx.StringData(parentName + "/networkConfig"),
		"peeredNetworkIpRange": llx.StringData(nc.PeeredNetworkIpRange),
		"egressOption":         llx.StringData(nc.EgressOption.String()),
	})
	if err != nil {
		return nil, err
	}
	mqlRef := res.(*mqlGcpProjectCloudBuildServiceWorkerPoolNetworkConfig)
	mqlRef.cachePeeredNetwork = nc.PeeredNetwork
	return res.(*mqlGcpProjectCloudBuildServiceWorkerPoolNetworkConfig), nil
}

func (g *mqlGcpProjectCloudBuildServiceWorkerPoolNetworkConfig) peeredNetworkRef() (*mqlGcpProjectComputeServiceNetwork, error) {
	n, err := getNetworkByUrl(g.cachePeeredNetwork, g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if n == nil {
		g.PeeredNetworkRef.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return n, nil
}

func (g *mqlGcpProjectCloudBuildServiceWorkerPoolNetworkConfig) id() (string, error) {
	if g.Id.Error != nil {
		return "", g.Id.Error
	}
	return g.Id.Data, nil
}

func (g *mqlGcpProjectCloudBuildService) builds() ([]any, error) {
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(cloudbuild.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := cloudbuild.NewClient(ctx, option.WithCredentials(creds), connection.GRPCClientTraceOption())
	if err != nil {
		return nil, err
	}
	defer client.Close()

	// NOTE: Like ListBuildTriggers, the project-scoped ListBuilds returns only
	// builds in the global region. Regional builds require enumerating
	// locations individually, which is not yet implemented.
	it := client.ListBuilds(ctx, &cloudbuildpb.ListBuildsRequest{
		ProjectId: projectId,
		PageSize:  maxCloudBuilds,
	})

	// ListBuilds returns builds newest-first and is unbounded — active projects
	// can accumulate tens of thousands of builds. Cap at the most recent
	// maxCloudBuilds and warn when truncated rather than silently paging the
	// entire history (which would make the query very slow).
	var res []any
	for {
		b, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			if isSkippable(err) {
				break
			}
			return nil, err
		}

		mqlBuild, err := newCloudBuild(g.MqlRuntime, projectId, b)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlBuild)

		if len(res) >= maxCloudBuilds {
			log.Warn().
				Str("project", projectId).
				Int("limit", maxCloudBuilds).
				Msg("reached Cloud Build history limit; returning only the most recent builds")
			break
		}
	}

	return res, nil
}

// maxCloudBuilds bounds how many of the most recent builds builds() returns, to
// keep the query responsive on projects with very long build histories.
const maxCloudBuilds = 500

func newCloudBuild(runtime *plugin.Runtime, projectId string, b *cloudbuildpb.Build) (*mqlGcpProjectCloudBuildServiceBuild, error) {
	source, err := protoToDict(b.GetSource())
	if err != nil {
		return nil, err
	}
	sourceProvenance, err := protoToDict(b.GetSourceProvenance())
	if err != nil {
		return nil, err
	}
	results, err := protoToDict(b.GetResults())
	if err != nil {
		return nil, err
	}

	images := make([]any, len(b.Images))
	for i, img := range b.Images {
		images[i] = img
	}
	tags := make([]any, len(b.Tags))
	for i, t := range b.Tags {
		tags[i] = t
	}
	var substitutions map[string]any
	if len(b.Substitutions) > 0 {
		substitutions = make(map[string]any, len(b.Substitutions))
		for k, v := range b.Substitutions {
			substitutions[k] = v
		}
	}

	res, err := CreateResource(runtime, "gcp.project.cloudBuildService.build", map[string]*llx.RawData{
		"projectId":        llx.StringData(projectId),
		"buildId":          llx.StringData(b.Id),
		"status":           llx.StringData(b.Status.String()),
		"statusDetail":     llx.StringData(b.StatusDetail),
		"source":           llx.DictData(source),
		"sourceProvenance": llx.DictData(sourceProvenance),
		"createTime":       llx.TimeDataPtr(timestampAsTimePtr(b.CreateTime)),
		"startTime":        llx.TimeDataPtr(timestampAsTimePtr(b.StartTime)),
		"finishTime":       llx.TimeDataPtr(timestampAsTimePtr(b.FinishTime)),
		"images":           llx.ArrayData(images, types.String),
		"results":          llx.DictData(results),
		"buildTriggerId":   llx.StringData(b.BuildTriggerId),
		"logUrl":           llx.StringData(b.LogUrl),
		"logsBucket":       llx.StringData(b.LogsBucket),
		"substitutions":    llx.MapData(substitutions, types.String),
		"tags":             llx.ArrayData(tags, types.String),
	})
	if err != nil {
		return nil, err
	}
	mqlBuild := res.(*mqlGcpProjectCloudBuildServiceBuild)
	mqlBuild.cacheProjectId = projectId
	mqlBuild.cacheBuildTriggerId = b.BuildTriggerId
	mqlBuild.cacheServiceAccount = b.ServiceAccount
	mqlBuild.cacheResults = b.GetResults()
	return mqlBuild, nil
}

func (g *mqlGcpProjectCloudBuildServiceBuild) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	if g.BuildId.Error != nil {
		return "", g.BuildId.Error
	}
	return fmt.Sprintf("gcp.project/%s/cloudBuildService.build/%s", g.ProjectId.Data, g.BuildId.Data), nil
}

type mqlGcpProjectCloudBuildServiceBuildInternal struct {
	cacheProjectId      string
	cacheBuildTriggerId string
	cacheServiceAccount string
	cacheResults        *cloudbuildpb.Results
}

func (g *mqlGcpProjectCloudBuildServiceBuild) pushedArtifacts() ([]any, error) {
	id, err := g.id()
	if err != nil {
		return nil, err
	}
	artifacts := cloudBuildPushedArtifacts(g.cacheResults)
	res := make([]any, 0, len(artifacts))
	for i, a := range artifacts {
		r, err := CreateResource(g.MqlRuntime, "gcp.project.cloudBuildService.build.artifact", map[string]*llx.RawData{
			"__id":                    llx.StringData(fmt.Sprintf("%s/pushedArtifacts/%d", id, i)),
			"kind":                    llx.StringData(a.kind),
			"uri":                     llx.StringData(a.uri),
			"digest":                  llx.StringDataPtr(a.digest),
			"artifactRegistryPackage": llx.StringData(a.artifactRegistryPackage),
			"ociMediaType":            llx.StringDataPtr(a.ociMediaType),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// cloudBuildArtifact is one artifact a build pushed.
type cloudBuildArtifact struct {
	kind                    string
	uri                     string
	digest                  *string
	artifactRegistryPackage string
	ociMediaType            *string
}

// cloudBuildPushedArtifacts lists the artifacts in a build's results:
// container images first, then generic, Python, Maven, Go module, and npm
// artifacts, each in the order the API reports them. Nil entries are skipped.
func cloudBuildPushedArtifacts(r *cloudbuildpb.Results) []cloudBuildArtifact {
	res := []cloudBuildArtifact{}
	if r == nil {
		return res
	}
	for _, img := range r.GetImages() {
		if img == nil {
			continue
		}
		var digest *string
		if d := img.GetDigest(); d != "" {
			digest = &d
		}
		mediaType := img.GetOciMediaType().String()
		res = append(res, cloudBuildArtifact{
			kind:                    "CONTAINER_IMAGE",
			uri:                     img.GetName(),
			digest:                  digest,
			artifactRegistryPackage: img.GetArtifactRegistryPackage(),
			ociMediaType:            &mediaType,
		})
	}
	for _, a := range r.GetGenericArtifacts() {
		if a == nil {
			continue
		}
		res = append(res, cloudBuildArtifact{
			kind:                    "GENERIC",
			uri:                     a.GetUri(),
			digest:                  cloudBuildDigest(a.GetArtifactFingerprint()),
			artifactRegistryPackage: a.GetArtifactRegistryPackage(),
		})
	}
	appendUploaded := func(kind string, uri string, hashes *cloudbuildpb.FileHashes, pkg string) {
		res = append(res, cloudBuildArtifact{
			kind:                    kind,
			uri:                     uri,
			digest:                  cloudBuildDigest(hashes),
			artifactRegistryPackage: pkg,
		})
	}
	for _, a := range r.GetPythonPackages() {
		if a != nil {
			appendUploaded("PYTHON_PACKAGE", a.GetUri(), a.GetFileHashes(), a.GetArtifactRegistryPackage())
		}
	}
	for _, a := range r.GetMavenArtifacts() {
		if a != nil {
			appendUploaded("MAVEN_ARTIFACT", a.GetUri(), a.GetFileHashes(), a.GetArtifactRegistryPackage())
		}
	}
	for _, a := range r.GetGoModules() {
		if a != nil {
			appendUploaded("GO_MODULE", a.GetUri(), a.GetFileHashes(), a.GetArtifactRegistryPackage())
		}
	}
	for _, a := range r.GetNpmPackages() {
		if a != nil {
			appendUploaded("NPM_PACKAGE", a.GetUri(), a.GetFileHashes(), a.GetArtifactRegistryPackage())
		}
	}
	return res
}

// cloudBuildDigest formats the SHA-256 hash of an artifact as sha256:<hex>,
// or its SHA-512 hash as sha512:<hex> when there is no SHA-256 one. Other
// hash types (MD5, Go module h1, directory sums) do not identify the pushed
// content the way a registry digest does and yield nil.
func cloudBuildDigest(h *cloudbuildpb.FileHashes) *string {
	var sha512 *string
	for _, fh := range h.GetFileHash() {
		if len(fh.GetValue()) == 0 {
			continue
		}
		switch fh.GetType() {
		case cloudbuildpb.Hash_SHA256:
			d := "sha256:" + hex.EncodeToString(fh.GetValue())
			return &d
		case cloudbuildpb.Hash_SHA512:
			if sha512 == nil {
				d := "sha512:" + hex.EncodeToString(fh.GetValue())
				sha512 = &d
			}
		}
	}
	return sha512
}

func (g *mqlGcpProjectCloudBuildServiceBuild) trigger() (*mqlGcpProjectCloudBuildServiceTrigger, error) {
	triggerId := g.cacheBuildTriggerId
	if triggerId == "" {
		g.Trigger.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}

	svc, err := NewResource(g.MqlRuntime, "gcp.project.cloudBuildService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.cacheProjectId),
	})
	if err != nil {
		return nil, err
	}
	triggers := svc.(*mqlGcpProjectCloudBuildService).GetTriggers()
	if triggers.Error != nil {
		return nil, triggers.Error
	}
	for _, t := range triggers.Data {
		trigger := t.(*mqlGcpProjectCloudBuildServiceTrigger)
		if trigger.TriggerId.Data == triggerId {
			return trigger, nil
		}
	}

	// Trigger not found (deleted, or a regional trigger absent from the
	// global ListBuildTriggers result).
	g.Trigger.State = plugin.StateIsNull | plugin.StateIsSet
	return nil, nil
}

func (g *mqlGcpProjectCloudBuildServiceBuild) iamServiceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	sa := g.cacheServiceAccount
	if sa == "" {
		g.IamServiceAccount.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	// Extract email from resource name: projects/{project}/serviceAccounts/{email}
	email := sa
	if _, after, ok := strings.CutLast(sa, "/"); ok {
		email = after
	}
	res, err := NewResource(g.MqlRuntime, "gcp.project.iamService.serviceAccount", map[string]*llx.RawData{
		"email":     llx.StringData(email),
		"projectId": llx.StringData(g.cacheProjectId),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectIamServiceServiceAccount), nil
}

// getCloudBuildWorkerPoolByName resolves a worker pool resource name
// (projects/{project}/locations/{location}/workerPools/{pool}) against the
// pools listed for its project. The number of defaultProject is listed under
// its ID. Returns nil when the name is empty, malformed, names another project
// by number, or no listed pool matches.
func getCloudBuildWorkerPoolByName(runtime *plugin.Runtime, name, defaultProject string) (*mqlGcpProjectCloudBuildServiceWorkerPool, error) {
	projectNumber := projectNumberOf(runtime, defaultProject)
	project := projectOfResourceName(name, "workerPools", defaultProject, projectNumber)
	if project == "" {
		return nil, nil
	}
	obj, err := CreateResource(runtime, "gcp.project.cloudBuildService", map[string]*llx.RawData{
		"projectId": llx.StringData(project),
	})
	if err != nil {
		return nil, err
	}
	pools := obj.(*mqlGcpProjectCloudBuildService).GetWorkerPools()
	if pools.Error != nil {
		return nil, pools.Error
	}
	for _, p := range pools.Data {
		pool := p.(*mqlGcpProjectCloudBuildServiceWorkerPool)
		if sameLocationScopedName(pool.Name.Data, name, defaultProject, projectNumber) {
			return pool, nil
		}
	}
	return nil, nil
}
