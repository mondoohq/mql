// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	ml "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/machinelearning/armmachinelearning/v4"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
)

// mlMaxJobs bounds the job listing of a workspace, which keeps every job ever
// submitted. The jobs field documents the bound.
const mlMaxJobs = 1000

// mlCollect walks a workspace pager and returns its rows without the nil ones,
// stopping once it holds limit rows. A limit of 0 reads every page. A next
// link seen before is an error, since the walk would never end.
func mlCollect[P, I any](ctx context.Context, p pager[P], page func(P) ([]*I, *string), limit int) ([]*I, error) {
	var res []*I
	seen := map[string]bool{}
	for p.More() {
		next, err := p.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		rows, nextLink := page(next)
		for _, row := range rows {
			if row == nil {
				continue
			}
			res = append(res, row)
			if limit > 0 && len(res) == limit {
				return res, nil
			}
		}
		if nextLink != nil && *nextLink != "" {
			if seen[*nextLink] {
				return nil, errors.New("azure returned the same page twice, the listing is incomplete")
			}
			seen[*nextLink] = true
		}
	}
	return res, nil
}

// mlReadError classifies a refused read as Forbidden and returns every other
// error unchanged.
func mlReadError(err error, permission string) error {
	if isAzureAccessDenied(err) {
		return llx.Forbidden(err, llx.WithPermissions(permission))
	}
	return err
}

// mlJobRunAs is what a job runs with: its identity and its compute target.
type mlJobRunAs struct {
	identityType *string
	// The managed identity is named by one of these, or by none for a
	// system-assigned identity.
	identityResourceID string
	identityClientID   string
	identityObjectID   string
	computeID          string
}

// mlJobRunAsFrom reads the identity and compute of a job. Nothing else of the
// job is kept, since its command, environment variables, and inputs can hold
// secrets.
func mlJobRunAsFrom(job *ml.JobBaseProperties) mlJobRunAs {
	var out mlJobRunAs
	if job == nil {
		return out
	}
	out.computeID = convert.ToValue(job.ComputeID)
	if job.Identity == nil {
		return out
	}
	if base := job.Identity.GetIdentityConfiguration(); base != nil {
		out.identityType = stringEnumPtr(base.IdentityType)
	}
	if mi, ok := job.Identity.(*ml.ManagedIdentity); ok && mi != nil {
		out.identityResourceID = convert.ToValue(mi.ResourceID)
		out.identityClientID = convert.ToValue(mi.ClientID)
		out.identityObjectID = convert.ToValue(mi.ObjectID)
	}
	return out
}

// managedIdentity resolves the user-assigned identity the job runs as, and
// sets field to null when it runs as none.
func (r mlJobRunAs) managedIdentity(runtime *plugin.Runtime, field *plugin.TValue[*mqlAzureSubscriptionManagedIdentity]) (*mqlAzureSubscriptionManagedIdentity, error) {
	if r.identityResourceID != "" {
		return userAssignedIdentityRef(runtime, r.identityResourceID, field)
	}
	if r.identityClientID == "" && r.identityObjectID == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	conn, err := azureConn(runtime)
	if err != nil {
		return nil, err
	}
	svc, err := NewResource(runtime, ResourceAzureSubscriptionAuthorizationService, map[string]*llx.RawData{
		"subscriptionId": llx.StringData(conn.SubId()),
	})
	if err != nil {
		return nil, err
	}
	identities := svc.(*mqlAzureSubscriptionAuthorizationService).GetManagedIdentities()
	if identities.Error != nil {
		return nil, mlReadError(identities.Error, "Microsoft.ManagedIdentity/userAssignedIdentities/read")
	}
	mi := userAssignedIdentityByClient(identities.Data, r.identityClientID)
	if mi == nil {
		mi = userAssignedIdentityByPrincipal(identities.Data, r.identityObjectID)
	}
	if mi == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return mi, nil
}

// userAssignedIdentityByClient finds the user-assigned identity with the given
// client ID.
func userAssignedIdentityByClient(identities []any, clientID string) *mqlAzureSubscriptionManagedIdentity {
	if clientID == "" {
		return nil
	}
	for _, item := range identities {
		if mi, ok := item.(*mqlAzureSubscriptionManagedIdentity); ok && strings.EqualFold(mi.ClientId.Data, clientID) {
			return mi
		}
	}
	return nil
}

// compute resolves the compute target from the workspace's compute list, and
// sets field to null when the job names none of them.
func (r mlJobRunAs) compute(runtime *plugin.Runtime, childID string, field *plugin.TValue[*mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute]) (*mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute, error) {
	if r.computeID == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	computes, err := mlWorkspaceComputes(runtime, childID)
	if err != nil {
		return nil, err
	}
	if computes.Error != nil {
		return nil, computes.Error
	}
	if computes.IsNull() {
		// computes reports a refused read as null, which must not read here
		// as a job without a compute target.
		return nil, llx.Forbidden(errors.New("not permitted to list the compute targets of the workspace"),
			llx.WithPermissions("Microsoft.MachineLearningServices/workspaces/computes/read"))
	}
	compute := mlComputeByID(computes.Data, r.computeID)
	if compute == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return compute, nil
}

// --- Schedules ---

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) schedules() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	subscriptionId, resourceGroup, workspaceName, err := mlWorkspaceScope(a.Id.Data)
	if err != nil {
		return nil, err
	}
	client, err := ml.NewSchedulesClient(subscriptionId, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	// Azure can leave disabled schedules out unless they are asked for.
	schedules, err := mlCollect(context.Background(),
		client.NewListPager(resourceGroup, workspaceName, &ml.SchedulesClientListOptions{
			ListViewType: new(ml.ScheduleListViewTypeAll),
		}),
		func(p ml.SchedulesClientListResponse) ([]*ml.Schedule, *string) { return p.Value, p.NextLink }, 0)
	if err != nil {
		return nil, mlReadError(err, "Microsoft.MachineLearningServices/workspaces/schedules/read")
	}
	res := make([]any, 0, len(schedules))
	for _, s := range schedules {
		mqlSchedule, err := mlScheduleToMql(a.MqlRuntime, s)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlSchedule)
	}
	return res, nil
}

type mqlAzureSubscriptionMachineLearningServiceWorkspaceScheduleInternal struct {
	cacheSystemData any
	cacheRunAs      mlJobRunAs
}

func mlScheduleToMql(runtime *plugin.Runtime, s *ml.Schedule) (*mqlAzureSubscriptionMachineLearningServiceWorkspaceSchedule, error) {
	p := orZero(s.Properties)

	trigger := &ml.TriggerBase{}
	var cronExpression, frequency *string
	var interval *int32
	if p.Trigger != nil {
		trigger = orZero(p.Trigger.GetTriggerBase())
	}
	switch t := p.Trigger.(type) {
	case *ml.CronTrigger:
		cronExpression = t.Expression
	case *ml.RecurrenceTrigger:
		frequency = stringEnumPtr(t.Frequency)
		interval = t.Interval
	}

	action := &ml.ScheduleActionBase{}
	if p.Action != nil {
		action = orZero(p.Action.GetScheduleActionBase())
	}
	var jobType *string
	var runAs mlJobRunAs
	if a, ok := p.Action.(*ml.JobScheduleAction); ok && a.JobDefinition != nil {
		if job := a.JobDefinition.GetJobBaseProperties(); job != nil {
			jobType = stringEnumPtr(job.JobType)
			runAs = mlJobRunAsFrom(job)
		}
	}

	res, err := CreateResource(runtime, ResourceAzureSubscriptionMachineLearningServiceWorkspaceSchedule, map[string]*llx.RawData{
		"id":                  llx.StringDataPtr(s.ID),
		"name":                llx.StringDataPtr(s.Name),
		"displayName":         llx.StringDataPtr(p.DisplayName),
		"description":         llx.StringDataPtr(p.Description),
		"tags":                llx.MapData(convert.PtrMapStrToInterface(p.Tags), types.String),
		"enabled":             llx.BoolDataPtr(p.IsEnabled),
		"provisioningState":   llx.StringDataPtr(stringEnumPtr(p.ProvisioningState)),
		"triggerType":         llx.StringDataPtr(stringEnumPtr(trigger.TriggerType)),
		"cronExpression":      llx.StringDataPtr(cronExpression),
		"recurrenceFrequency": llx.StringDataPtr(frequency),
		"recurrenceInterval":  llx.IntDataPtr(interval),
		"timeZone":            llx.StringDataPtr(trigger.TimeZone),
		"startTime":           llx.StringDataPtr(trigger.StartTime),
		"endTime":             llx.StringDataPtr(trigger.EndTime),
		"actionType":          llx.StringDataPtr(stringEnumPtr(action.ActionType)),
		"jobType":             llx.StringDataPtr(jobType),
		"jobIdentityType":     llx.StringDataPtr(runAs.identityType),
	})
	if err != nil {
		return nil, err
	}
	sysData, err := convert.JsonToDict(s.SystemData)
	if err != nil {
		return nil, err
	}
	mqlSchedule := res.(*mqlAzureSubscriptionMachineLearningServiceWorkspaceSchedule)
	mqlSchedule.cacheSystemData = sysData
	mqlSchedule.cacheRunAs = runAs
	return mqlSchedule, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceSchedule) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceSchedule) jobManagedIdentity() (*mqlAzureSubscriptionManagedIdentity, error) {
	return a.cacheRunAs.managedIdentity(a.MqlRuntime, &a.JobManagedIdentity)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceSchedule) jobCompute() (*mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute, error) {
	return a.cacheRunAs.compute(a.MqlRuntime, a.Id.Data, &a.JobCompute)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceSchedule) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}

// --- Jobs ---

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspace) jobs() ([]any, error) {
	conn, err := azureConn(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	subscriptionId, resourceGroup, workspaceName, err := mlWorkspaceScope(a.Id.Data)
	if err != nil {
		return nil, err
	}
	client, err := ml.NewJobsClient(subscriptionId, conn.Token(), &arm.ClientOptions{
		ClientOptions: conn.ClientOptions(),
	})
	if err != nil {
		return nil, err
	}
	jobs, err := mlCollect(context.Background(),
		client.NewListPager(resourceGroup, workspaceName, &ml.JobsClientListOptions{
			ListViewType: new(ml.ListViewTypeActiveOnly),
		}),
		func(p ml.JobsClientListResponse) ([]*ml.JobBase, *string) { return p.Value, p.NextLink }, mlMaxJobs)
	if err != nil {
		return nil, mlReadError(err, "Microsoft.MachineLearningServices/workspaces/jobs/read")
	}
	res := make([]any, 0, len(jobs))
	for _, j := range jobs {
		mqlJob, err := mlJobToMql(a.MqlRuntime, j)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlJob)
	}
	return res, nil
}

type mqlAzureSubscriptionMachineLearningServiceWorkspaceJobInternal struct {
	cacheSystemData any
	cacheRunAs      mlJobRunAs
}

func mlJobToMql(runtime *plugin.Runtime, j *ml.JobBase) (*mqlAzureSubscriptionMachineLearningServiceWorkspaceJob, error) {
	var p *ml.JobBaseProperties
	if j.Properties != nil {
		p = j.Properties.GetJobBaseProperties()
	}
	p = orZero(p)
	runAs := mlJobRunAsFrom(p)

	res, err := CreateResource(runtime, ResourceAzureSubscriptionMachineLearningServiceWorkspaceJob, map[string]*llx.RawData{
		"id":             llx.StringDataPtr(j.ID),
		"name":           llx.StringDataPtr(j.Name),
		"displayName":    llx.StringDataPtr(p.DisplayName),
		"description":    llx.StringDataPtr(p.Description),
		"tags":           llx.MapData(convert.PtrMapStrToInterface(p.Tags), types.String),
		"jobType":        llx.StringDataPtr(stringEnumPtr(p.JobType)),
		"status":         llx.StringDataPtr(stringEnumPtr(p.Status)),
		"experimentName": llx.StringDataPtr(p.ExperimentName),
		"identityType":   llx.StringDataPtr(runAs.identityType),
	})
	if err != nil {
		return nil, err
	}
	sysData, err := convert.JsonToDict(j.SystemData)
	if err != nil {
		return nil, err
	}
	mqlJob := res.(*mqlAzureSubscriptionMachineLearningServiceWorkspaceJob)
	mqlJob.cacheSystemData = sysData
	mqlJob.cacheRunAs = runAs
	return mqlJob, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceJob) id() (string, error) {
	return a.Id.Data, nil
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceJob) managedIdentity() (*mqlAzureSubscriptionManagedIdentity, error) {
	return a.cacheRunAs.managedIdentity(a.MqlRuntime, &a.ManagedIdentity)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceJob) compute() (*mqlAzureSubscriptionMachineLearningServiceWorkspaceCompute, error) {
	return a.cacheRunAs.compute(a.MqlRuntime, a.Id.Data, &a.Compute)
}

func (a *mqlAzureSubscriptionMachineLearningServiceWorkspaceJob) systemMetadata() (*mqlAzureSubscriptionSystemData, error) {
	return systemMetadataFromRaw(a.MqlRuntime, a.Id.Data, a.cacheSystemData, &a.SystemMetadata)
}
