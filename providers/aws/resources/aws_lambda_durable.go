// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
)

// isDurableFunction reports whether the function carries a durable
// configuration. Only durable functions have durable execution jobs, so the
// others skip the call.
func (a *mqlAwsLambdaFunction) isDurableFunction() bool {
	return a.DurableExecutionTimeout.IsSet() && !a.DurableExecutionTimeout.IsNull()
}

func (a *mqlAwsLambdaFunction) durableExecutionJobs() ([]any, error) {
	res := []any{}
	if !a.isDurableFunction() {
		return res, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Lambda(a.Region.Data)
	functionArn := a.Arn.Data

	paginator := lambda.NewListDurableExecutionJobsPaginator(svc, &lambda.ListDurableExecutionJobsInput{
		FunctionName: &functionArn,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("lambda:ListDurableExecutionJobs"))
			}
			return nil, err
		}
		for _, job := range page.Jobs {
			mqlJob, err := newMqlAwsLambdaFunctionDurableExecutionJob(a.MqlRuntime, functionArn, job)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlJob)
		}
	}
	return res, nil
}

func newMqlAwsLambdaFunctionDurableExecutionJob(runtime *plugin.Runtime, functionArn string, job lambdatypes.DurableExecutionJob) (plugin.Resource, error) {
	return CreateResource(runtime, "aws.lambda.function.durableExecutionJob",
		map[string]*llx.RawData{
			"__id":      llx.StringData(functionArn + "/durableExecutionJob/" + convert.ToValue(job.JobId)),
			"id":        llx.StringDataPtr(job.JobId),
			"type":      llx.StringDataPtr(nonEmptyEnum(job.JobType)),
			"status":    llx.StringDataPtr(nonEmptyEnum(job.JobStatus)),
			"dryRun":    llx.BoolData(job.DryRun),
			"qualifier": llx.StringDataPtr(job.Qualifier),
			"startedAt": llx.TimeDataPtr(job.StartTimestamp),
			"endedAt":   llx.TimeDataPtr(job.EndTimestamp),
		})
}

func (a *mqlAwsLambdaFunctionDurableExecutionJob) id() (string, error) {
	return a.__id, nil
}
