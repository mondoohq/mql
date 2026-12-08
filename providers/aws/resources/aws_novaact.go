// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/service/novaact"
	novaacttypes "github.com/aws/aws-sdk-go-v2/service/novaact/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
)

// novaActService is the client key Nova Act calls are classified and
// reported under.
const novaActService = "novaact"

func (a *mqlAwsNovaAct) id() (string, error) {
	return ResourceAwsNovaAct, nil
}

func (a *mqlAwsNovaAct) workflowDefinitions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, novaActService, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.NovaAct(region)
		res := []any{}
		paginator := novaact.NewListWorkflowDefinitionsPaginator(svc, &novaact.ListWorkflowDefinitionsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, d := range page.WorkflowDefinitionSummaries {
				r, err := CreateResource(a.MqlRuntime, ResourceAwsNovaActWorkflowDefinition, map[string]*llx.RawData{
					"__id":      llx.StringDataPtr(d.WorkflowDefinitionArn),
					"arn":       llx.StringDataPtr(d.WorkflowDefinitionArn),
					"name":      llx.StringDataPtr(d.WorkflowDefinitionName),
					"region":    llx.StringData(region),
					"status":    llx.StringData(string(d.Status)),
					"createdAt": llx.TimeDataPtr(d.CreatedAt),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
		return res, nil
	})
}

// --- Workflow definitions ---

type mqlAwsNovaActWorkflowDefinitionInternal struct {
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *novaact.GetWorkflowDefinitionOutput
	detailErr error
}

func (a *mqlAwsNovaActWorkflowDefinition) fetchDetail() (*novaact.GetWorkflowDefinitionOutput, error) {
	if a.fetched.Load() {
		return a.detail, a.detailErr
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, a.detailErr
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	name := a.Name.Data
	resp, err := conn.NovaAct(a.Region.Data).GetWorkflowDefinition(context.Background(), &novaact.GetWorkflowDefinitionInput{
		WorkflowDefinitionName: &name,
	})
	if err != nil {
		a.detailErr = refusedAsForbidden(err, "nova-act:GetWorkflowDefinition")
	} else if resp == nil {
		a.detailErr = fmt.Errorf("aws.novaAct.workflowDefinition %q not found", name)
	} else {
		a.detail = resp
	}
	a.fetched.Store(true)
	return a.detail, a.detailErr
}

func (a *mqlAwsNovaActWorkflowDefinition) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.Description), nil
}

// novaActExport returns the export bucket and key prefix of a workflow
// definition, empty when it has no export configuration.
func novaActExport(c *novaacttypes.WorkflowExportConfig) (bucket string, prefix string) {
	if c == nil {
		return "", ""
	}
	return convert.ToValue(c.S3BucketName), convert.ToValue(c.S3KeyPrefix)
}

func (a *mqlAwsNovaActWorkflowDefinition) exportBucket() (*mqlAwsS3Bucket, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	bucket, _ := novaActExport(d.ExportConfig)
	return bedrockS3BucketByName(a.MqlRuntime, bucket, &a.ExportBucket)
}

func (a *mqlAwsNovaActWorkflowDefinition) exportKeyPrefix() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.ExportConfig == nil {
		a.ExportKeyPrefix.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	_, prefix := novaActExport(d.ExportConfig)
	return prefix, nil
}

// novaActTrace splits an optional trace location into its location and type.
func novaActTrace(t *novaacttypes.TraceLocation) (location *string, locationType *string) {
	if t == nil {
		return nil, nil
	}
	if t.LocationType != "" {
		s := string(t.LocationType)
		locationType = &s
	}
	return t.Location, locationType
}

func (a *mqlAwsNovaActWorkflowDefinition) runs() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.NovaAct(a.Region.Data)
	name := a.Name.Data
	res := []any{}
	paginator := novaact.NewListWorkflowRunsPaginator(svc, &novaact.ListWorkflowRunsInput{
		WorkflowDefinitionName: &name,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, refusedAsForbidden(err, "nova-act:ListWorkflowRuns")
		}
		for _, run := range page.WorkflowRunSummaries {
			location, locationType := novaActTrace(run.TraceLocation)
			r, err := CreateResource(a.MqlRuntime, ResourceAwsNovaActWorkflowRun, map[string]*llx.RawData{
				"__id":                   llx.StringDataPtr(run.WorkflowRunArn),
				"arn":                    llx.StringDataPtr(run.WorkflowRunArn),
				"id":                     llx.StringDataPtr(run.WorkflowRunId),
				"workflowDefinitionName": llx.StringData(name),
				"region":                 llx.StringData(a.Region.Data),
				"status":                 llx.StringData(string(run.Status)),
				"startedAt":              llx.TimeDataPtr(run.StartedAt),
				"endedAt":                llx.TimeDataPtr(run.EndedAt),
				"traceLocation":          llx.StringDataPtr(location),
				"traceLocationType":      llx.StringDataPtr(locationType),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}

// --- Workflow runs ---

type mqlAwsNovaActWorkflowRunInternal struct {
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *novaact.GetWorkflowRunOutput
	detailErr error
}

func (a *mqlAwsNovaActWorkflowRun) fetchDetail() (*novaact.GetWorkflowRunOutput, error) {
	if a.fetched.Load() {
		return a.detail, a.detailErr
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, a.detailErr
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	name := a.WorkflowDefinitionName.Data
	runID := a.Id.Data
	resp, err := conn.NovaAct(a.Region.Data).GetWorkflowRun(context.Background(), &novaact.GetWorkflowRunInput{
		WorkflowDefinitionName: &name,
		WorkflowRunId:          &runID,
	})
	if err != nil {
		a.detailErr = refusedAsForbidden(err, "nova-act:GetWorkflowRun")
	} else if resp == nil {
		a.detailErr = fmt.Errorf("aws.novaAct.workflowRun %q not found", runID)
	} else {
		a.detail = resp
	}
	a.fetched.Store(true)
	return a.detail, a.detailErr
}

func (a *mqlAwsNovaActWorkflowRun) modelId() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(d.ModelId), nil
}

func (a *mqlAwsNovaActWorkflowRun) logGroup() (*mqlAwsCloudwatchLoggroup, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	name := convert.ToValue(d.LogGroupName)
	if name == "" {
		a.LogGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	// Nova Act writes to a log group in the run's own region and account.
	res, err := NewResource(a.MqlRuntime, ResourceAwsCloudwatchLoggroup, map[string]*llx.RawData{
		"arn": llx.StringData(fmt.Sprintf(logGroupArnPattern, a.Region.Data, conn.AccountId(), name)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsCloudwatchLoggroup), nil
}

func (a *mqlAwsNovaActWorkflowRun) acts() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.NovaAct(a.Region.Data)
	name := a.WorkflowDefinitionName.Data
	runID := a.Id.Data
	res := []any{}
	paginator := novaact.NewListActsPaginator(svc, &novaact.ListActsInput{
		WorkflowDefinitionName: &name,
		WorkflowRunId:          &runID,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return nil, refusedAsForbidden(err, "nova-act:ListActs")
		}
		for _, act := range page.ActSummaries {
			location, locationType := novaActTrace(act.TraceLocation)
			r, err := CreateResource(a.MqlRuntime, ResourceAwsNovaActAct, map[string]*llx.RawData{
				"__id":              llx.StringData(a.Arn.Data + "/act/" + convert.ToValue(act.ActId)),
				"id":                llx.StringDataPtr(act.ActId),
				"sessionId":         llx.StringDataPtr(act.SessionId),
				"status":            llx.StringData(string(act.Status)),
				"startedAt":         llx.TimeDataPtr(act.StartedAt),
				"endedAt":           llx.TimeDataPtr(act.EndedAt),
				"traceLocation":     llx.StringDataPtr(location),
				"traceLocationType": llx.StringDataPtr(locationType),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, r)
		}
	}
	return res, nil
}
