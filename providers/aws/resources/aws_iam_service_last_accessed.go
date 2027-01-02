// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awssdkretry "github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
)

// The poll interval starts small and grows up to the cap while waiting on a
// report job (or while IAM throttles the poll). The timeout bounds the whole
// wait from generation through the last page.
var (
	serviceLastAccessedPollInterval    = 500 * time.Millisecond
	serviceLastAccessedMaxPollInterval = 5 * time.Second
	serviceLastAccessedTimeout         = 45 * time.Second
	serviceLastAccessedMaxConcurrent   = 4
	serviceLastAccessedSleep           = sleepServiceLastAccessed
)

const serviceLastAccessedSemaphore = "iam:serviceLastAccessedDetails"

func sleepServiceLastAccessed(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// isIamThrottlingError reports whether IAM refused a call for being over the
// rate limit. The SDK's own throttle classifier covers modeled codes such as
// Throttling and ThrottlingException plus unmodeled HTTP 429 responses.
func isIamThrottlingError(err error) bool {
	if err == nil {
		return false
	}
	return awssdkretry.IsErrorThrottles(awssdkretry.DefaultThrottles).IsErrorThrottle(err) == aws.TrueTernary
}

func serviceLastAccessedTimedOut(deadline time.Time, entityArn string) error {
	if time.Now().Before(deadline) {
		return nil
	}
	return fmt.Errorf("timed out waiting for the IAM service last accessed report for %s", entityArn)
}

// waitServiceLastAccessed sleeps before the next poll, growing the wait up to
// serviceLastAccessedMaxPollInterval and never past the deadline. It returns
// the interval to use for the following wait.
func waitServiceLastAccessed(ctx context.Context, deadline time.Time, interval time.Duration, entityArn string) (time.Duration, error) {
	if err := serviceLastAccessedTimedOut(deadline, entityArn); err != nil {
		return interval, err
	}
	wait := interval
	if remaining := time.Until(deadline); wait > remaining {
		wait = remaining
	}
	if wait > 0 {
		if err := serviceLastAccessedSleep(ctx, wait); err != nil {
			return interval, err
		}
	}
	next := interval * 2
	if next > serviceLastAccessedMaxPollInterval || next <= 0 {
		next = serviceLastAccessedMaxPollInterval
	}
	return next, nil
}

// acquireLastAccessedSlot bounds the number of concurrent IAM service last
// accessed report jobs on one connection, since every job both generates and
// polls and parallel assets share the IAM rate limit.
func acquireLastAccessedSlot(ctx context.Context, runtime *plugin.Runtime) (func(), error) {
	if runtime == nil {
		return func() {}, nil
	}
	conn, ok := runtime.Connection.(*connection.AwsConnection)
	if !ok || conn == nil {
		return func() {}, nil
	}
	sem := conn.Semaphore(serviceLastAccessedSemaphore, serviceLastAccessedMaxConcurrent)
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// lastAccessedServicesForArn collects the IAM service-last-accessed report for
// one user, group, role, or policy. IAM produces the report asynchronously: the
// generate call returns a job id and the get call reports IN_PROGRESS until the
// job finishes. A throttled poll leaves the job running, so it is retried with
// a growing wait just like IN_PROGRESS rather than ending the read. It polls up
// to serviceLastAccessedTimeout and returns an error rather than a short list
// when the job has not finished, so an incomplete report is never read as "no
// service was ever used".
func lastAccessedServicesForArn(ctx context.Context, runtime *plugin.Runtime, svc *iam.Client, entityArn string) ([]any, error) {
	release, err := acquireLastAccessedSlot(ctx, runtime)
	if err != nil {
		return nil, err
	}
	defer release()

	deadline := time.Now().Add(serviceLastAccessedTimeout)
	backoff := serviceLastAccessedPollInterval

	var job *iam.GenerateServiceLastAccessedDetailsOutput
	for {
		if err := serviceLastAccessedTimedOut(deadline, entityArn); err != nil {
			return nil, err
		}
		job, err = svc.GenerateServiceLastAccessedDetails(ctx, &iam.GenerateServiceLastAccessedDetailsInput{
			Arn: &entityArn,
		})
		if err == nil {
			break
		}
		if !isIamThrottlingError(err) {
			return nil, err
		}
		backoff, err = waitServiceLastAccessed(ctx, deadline, backoff, entityArn)
		if err != nil {
			return nil, err
		}
	}

	res := []any{}
	var marker *string
	backoff = serviceLastAccessedPollInterval
	for {
		if err := serviceLastAccessedTimedOut(deadline, entityArn); err != nil {
			return nil, err
		}
		details, err := svc.GetServiceLastAccessedDetails(ctx, &iam.GetServiceLastAccessedDetailsInput{
			JobId:  job.JobId,
			Marker: marker,
		})
		if err != nil {
			if !isIamThrottlingError(err) {
				return nil, err
			}
			backoff, err = waitServiceLastAccessed(ctx, deadline, backoff, entityArn)
			if err != nil {
				return nil, err
			}
			continue
		}

		switch details.JobStatus {
		case iamtypes.JobStatusTypeInProgress:
			backoff, err = waitServiceLastAccessed(ctx, deadline, backoff, entityArn)
			if err != nil {
				return nil, err
			}
			continue
		case iamtypes.JobStatusTypeFailed:
			return nil, fmt.Errorf("IAM could not generate the service last accessed report for %s: %s",
				entityArn, jobErrorDetails(details.Error))
		}

		// A successful page resets the backoff for the next wait, if any.
		backoff = serviceLastAccessedPollInterval
		for i := range details.ServicesLastAccessed {
			service := details.ServicesLastAccessed[i]
			mqlService, err := CreateResource(runtime, ResourceAwsIamServiceLastAccessed,
				map[string]*llx.RawData{
					"__id":                       llx.StringData(entityArn + "/serviceLastAccessed/" + convert.ToValue(service.ServiceNamespace)),
					"serviceName":                llx.StringDataPtr(service.ServiceName),
					"serviceNamespace":           llx.StringDataPtr(service.ServiceNamespace),
					"lastAuthenticatedAt":        llx.TimeDataPtr(service.LastAuthenticated),
					"lastAuthenticatedEntity":    llx.StringDataPtr(service.LastAuthenticatedEntity),
					"lastAuthenticatedRegion":    llx.StringDataPtr(service.LastAuthenticatedRegion),
					"totalAuthenticatedEntities": llx.IntDataDefault(service.TotalAuthenticatedEntities, 0),
				})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlService)
		}

		if !details.IsTruncated {
			return res, nil
		}
		marker = details.Marker
	}
}

// jobErrorDetails renders the reason IAM gave for a failed report job.
func jobErrorDetails(details *iamtypes.ErrorDetails) string {
	if details == nil {
		return "no reason reported"
	}
	return fmt.Sprintf("%s (%s)", convert.ToValue(details.Message), convert.ToValue(details.Code))
}

func (a *mqlAwsIamRole) lastAccessedServices() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return lastAccessedServicesForArn(context.Background(), a.MqlRuntime, conn.Iam(""), a.Arn.Data)
}

func (a *mqlAwsIamUser) lastAccessedServices() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return lastAccessedServicesForArn(context.Background(), a.MqlRuntime, conn.Iam(""), a.Arn.Data)
}

func (a *mqlAwsIamGroup) lastAccessedServices() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return lastAccessedServicesForArn(context.Background(), a.MqlRuntime, conn.Iam(""), a.Arn.Data)
}

func (a *mqlAwsIamPolicy) lastAccessedServices() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return lastAccessedServicesForArn(context.Background(), a.MqlRuntime, conn.Iam(""), a.Arn.Data)
}
