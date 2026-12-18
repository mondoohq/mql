// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	ldapi "github.com/launchdarkly/api-client-go/v27"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// --- projects ---

func newProject(runtime *plugin.Runtime, p *ldapi.Project) (*mqlLaunchdarklyProject, error) {
	var usingEnvID, usingMobileKey *bool
	if p.DefaultClientSideAvailability != nil {
		usingEnvID = p.DefaultClientSideAvailability.UsingEnvironmentId
		usingMobileKey = p.DefaultClientSideAvailability.UsingMobileKey
	}
	res, err := CreateResource(runtime, "launchdarkly.project", map[string]*llx.RawData{
		"__id":                                llx.StringData("launchdarkly.project/" + p.Key),
		"id":                                  llx.StringData(p.Id),
		"key":                                 llx.StringData(p.Key),
		"name":                                llx.StringData(p.Name),
		"tags":                                llx.ArrayData(strSlice(p.Tags), types.String),
		"defaultClientSideUsingEnvironmentId": llx.BoolDataPtr(usingEnvID),
		"defaultClientSideUsingMobileKey":     llx.BoolDataPtr(usingMobileKey),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlLaunchdarklyProject), nil
}

func (r *mqlLaunchdarklyProject) environments() ([]any, error) {
	envs, err := conn(r.MqlRuntime).ListEnvironments(context.Background(), r.Key.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(envs))
	for i := range envs {
		e, err := newEnvironment(r.MqlRuntime, r.Key.Data, &envs[i])
		if err != nil {
			return nil, err
		}
		res = append(res, e)
	}
	return res, nil
}

func (r *mqlLaunchdarklyProject) featureFlags() ([]any, error) {
	flags, err := conn(r.MqlRuntime).ListFeatureFlags(context.Background(), r.Key.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(flags))
	for i := range flags {
		f, err := newFeatureFlag(r.MqlRuntime, r.Key.Data, &flags[i])
		if err != nil {
			return nil, err
		}
		res = append(res, f)
	}
	return res, nil
}

// projectByKey returns the project with the given key, or nil when the
// account does not list one.
func projectByKey(runtime *plugin.Runtime, key string) (*mqlLaunchdarklyProject, error) {
	return lookup(runtime, key, "projectsByKey", (*mqlLaunchdarkly).GetProjects,
		func(p *mqlLaunchdarklyProject) []string { return []string{p.Key.Data} })
}

// initLaunchdarklyProject resolves a project by key through the account's
// project listing.
func initLaunchdarklyProject(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	key := stringArg(args, "key")
	if key == "" {
		return nil, nil, errors.New("launchdarkly.project requires a key")
	}
	p, err := projectByKey(runtime, key)
	if err != nil {
		return nil, nil, err
	}
	if p == nil {
		return nil, nil, notFound("launchdarkly.project", "key", key)
	}
	return nil, p, nil
}

// --- environments ---

type mqlLaunchdarklyEnvironmentInternal struct {
	cacheProjectKey string
}

// approvalFields are the flattened approval settings of an environment. Every
// field is nil when the environment has no approval settings.
type approvalFields struct {
	required                *bool
	minNumApprovals         *int64
	canReviewOwnRequest     *bool
	canApplyDeclinedChanges *bool
	bypassForPending        *bool
	autoApplyApproved       *bool
	requiredApprovalTags    []any
	serviceKind             *string
}

func flattenApprovals(a *ldapi.ApprovalSettings) approvalFields {
	if a == nil {
		return approvalFields{}
	}
	minNum := int64(a.MinNumApprovals)
	return approvalFields{
		required:                &a.Required,
		minNumApprovals:         &minNum,
		canReviewOwnRequest:     &a.CanReviewOwnRequest,
		canApplyDeclinedChanges: &a.CanApplyDeclinedChanges,
		bypassForPending:        &a.BypassApprovalsForPendingChanges,
		autoApplyApproved:       a.AutoApplyApprovedChanges,
		requiredApprovalTags:    strSlice(a.RequiredApprovalTags),
		serviceKind:             &a.ServiceKind,
	}
}

// approvalDict turns approval settings into a dict. The service
// configuration is left out: it can hold credentials of an external change
// management service.
func approvalDict(a ldapi.ApprovalSettings) map[string]any {
	d := map[string]any{
		"required":                 a.Required,
		"minNumApprovals":          int64(a.MinNumApprovals),
		"canReviewOwnRequest":      a.CanReviewOwnRequest,
		"canApplyDeclinedChanges":  a.CanApplyDeclinedChanges,
		"bypassForPendingChanges":  a.BypassApprovalsForPendingChanges,
		"requiredTags":             strSlice(a.RequiredApprovalTags),
		"serviceKind":              a.ServiceKind,
		"autoApplyApprovedChanges": nil,
	}
	if a.AutoApplyApprovedChanges != nil {
		d["autoApplyApprovedChanges"] = *a.AutoApplyApprovedChanges
	}
	return d
}

func resourceApprovals(m *map[string]ldapi.ApprovalSettings) map[string]any {
	res := map[string]any{}
	if m == nil {
		return res
	}
	for kind, a := range *m {
		res[kind] = approvalDict(a)
	}
	return res
}

// newEnvironment creates an environment resource. The SDK key and the
// mobile key, which the listing answers, are never read.
func newEnvironment(runtime *plugin.Runtime, projectKey string, e *ldapi.Environment) (*mqlLaunchdarklyEnvironment, error) {
	ap := flattenApprovals(e.ApprovalSettings)
	tags := llx.ArrayData(ap.requiredApprovalTags, types.String)
	if ap.requiredApprovalTags == nil {
		tags = llx.NilData
	}
	res, err := CreateResource(runtime, "launchdarkly.environment", map[string]*llx.RawData{
		"__id":                             llx.StringData("launchdarkly.environment/" + projectKey + "/" + e.Key),
		"id":                               llx.StringData(e.Id),
		"key":                              llx.StringData(e.Key),
		"name":                             llx.StringData(e.Name),
		"color":                            llx.StringData(e.Color),
		"defaultTtlMinutes":                llx.IntData(int64(e.DefaultTtl)),
		"secureMode":                       llx.BoolData(e.SecureMode),
		"defaultTrackEvents":               llx.BoolData(e.DefaultTrackEvents),
		"requireComments":                  llx.BoolData(e.RequireComments),
		"confirmChanges":                   llx.BoolData(e.ConfirmChanges),
		"critical":                         llx.BoolData(e.Critical),
		"tags":                             llx.ArrayData(strSlice(e.Tags), types.String),
		"approvalRequired":                 llx.BoolDataPtr(ap.required),
		"approvalMinNumApprovals":          llx.IntDataPtr(ap.minNumApprovals),
		"approvalCanReviewOwnRequest":      llx.BoolDataPtr(ap.canReviewOwnRequest),
		"approvalCanApplyDeclinedChanges":  llx.BoolDataPtr(ap.canApplyDeclinedChanges),
		"approvalBypassForPendingChanges":  llx.BoolDataPtr(ap.bypassForPending),
		"approvalAutoApplyApprovedChanges": llx.BoolDataPtr(ap.autoApplyApproved),
		"approvalRequiredTags":             tags,
		"approvalServiceKind":              llx.StringDataPtr(ap.serviceKind),
		"resourceApprovalSettings":         llx.MapData(resourceApprovals(e.ResourceApprovalSettings), types.Dict),
	})
	if err != nil {
		return nil, err
	}
	env := res.(*mqlLaunchdarklyEnvironment)
	env.cacheProjectKey = projectKey
	return env, nil
}

func (r *mqlLaunchdarklyEnvironment) project() (*mqlLaunchdarklyProject, error) {
	p, err := projectByKey(r.MqlRuntime, r.cacheProjectKey)
	if err != nil {
		return nil, err
	}
	if p == nil {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p, nil
}

// --- feature flags ---

type mqlLaunchdarklyFeatureFlagInternal struct {
	cacheProjectKey        string
	cacheMaintainerId      string
	cacheMaintainerTeamKey string
}

// newFeatureFlag creates a feature flag resource from its summary. Targeting
// rules are not part of the summary and are not read.
func newFeatureFlag(runtime *plugin.Runtime, projectKey string, f *ldapi.FeatureFlag) (*mqlLaunchdarklyFeatureFlag, error) {
	res, err := CreateResource(runtime, "launchdarkly.featureFlag", map[string]*llx.RawData{
		"__id":        llx.StringData("launchdarkly.featureFlag/" + projectKey + "/" + f.Key),
		"key":         llx.StringData(f.Key),
		"name":        llx.StringData(f.Name),
		"description": llx.StringDataPtr(f.Description),
		"kind":        llx.StringData(f.Kind),
		"temporary":   llx.BoolData(f.Temporary),
		"archived":    llx.BoolData(f.Archived),
		"deprecated":  llx.BoolData(f.Deprecated != nil && *f.Deprecated),
		"tags":        llx.ArrayData(strSlice(f.Tags), types.String),
		"createdAt":   llx.TimeDataPtr(msTime(f.CreationDate)),
		"archivedAt":  llx.TimeDataPtr(msTimePtr(f.ArchivedDate)),
	})
	if err != nil {
		return nil, err
	}
	flag := res.(*mqlLaunchdarklyFeatureFlag)
	flag.cacheProjectKey = projectKey
	flag.cacheMaintainerId = flagMaintainerID(f)
	flag.cacheMaintainerTeamKey = flagMaintainerTeamKey(f)
	return flag, nil
}

// flagMaintainerID returns the ID of the member who maintains a flag, from
// maintainerId or, when only the expanded maintainer is set, from it.
func flagMaintainerID(f *ldapi.FeatureFlag) string {
	if f.MaintainerId != nil && *f.MaintainerId != "" {
		return *f.MaintainerId
	}
	if f.Maintainer != nil {
		return f.Maintainer.Id
	}
	return ""
}

// flagMaintainerTeamKey returns the key of the team that maintains a flag.
func flagMaintainerTeamKey(f *ldapi.FeatureFlag) string {
	if f.MaintainerTeamKey != nil && *f.MaintainerTeamKey != "" {
		return *f.MaintainerTeamKey
	}
	if f.MaintainerTeam != nil {
		return f.MaintainerTeam.Key
	}
	return ""
}

func (r *mqlLaunchdarklyFeatureFlag) project() (*mqlLaunchdarklyProject, error) {
	p, err := projectByKey(r.MqlRuntime, r.cacheProjectKey)
	if err != nil {
		return nil, err
	}
	if p == nil {
		r.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p, nil
}

func (r *mqlLaunchdarklyFeatureFlag) maintainer() (*mqlLaunchdarklyMember, error) {
	m, err := memberByID(r.MqlRuntime, r.cacheMaintainerId)
	if err != nil {
		return nil, err
	}
	if m == nil {
		r.Maintainer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return m, nil
}

func (r *mqlLaunchdarklyFeatureFlag) maintainerTeam() (*mqlLaunchdarklyTeam, error) {
	t, err := teamByKey(r.MqlRuntime, r.cacheMaintainerTeamKey)
	if err != nil {
		return nil, err
	}
	if t == nil {
		r.MaintainerTeam.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return t, nil
}
