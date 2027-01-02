// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// withLastAccessedPollSettings shortens the poll timings for one test and
// records every wait the poller takes. Tests in this package do not use
// t.Parallel, so replacing the package-level timings is safe and restored on
// cleanup.
func withLastAccessedPollSettings(t *testing.T, interval, maxInterval, timeout time.Duration, maxConcurrent int) *[]time.Duration {
	t.Helper()
	oldInterval := serviceLastAccessedPollInterval
	oldMaxInterval := serviceLastAccessedMaxPollInterval
	oldTimeout := serviceLastAccessedTimeout
	oldMaxConcurrent := serviceLastAccessedMaxConcurrent
	oldSleep := serviceLastAccessedSleep

	var mu sync.Mutex
	waits := []time.Duration{}
	serviceLastAccessedPollInterval = interval
	serviceLastAccessedMaxPollInterval = maxInterval
	serviceLastAccessedTimeout = timeout
	serviceLastAccessedMaxConcurrent = maxConcurrent
	serviceLastAccessedSleep = func(ctx context.Context, d time.Duration) error {
		mu.Lock()
		waits = append(waits, d)
		mu.Unlock()
		return oldSleep(ctx, d)
	}
	t.Cleanup(func() {
		serviceLastAccessedPollInterval = oldInterval
		serviceLastAccessedMaxPollInterval = oldMaxInterval
		serviceLastAccessedTimeout = oldTimeout
		serviceLastAccessedMaxConcurrent = oldMaxConcurrent
		serviceLastAccessedSleep = oldSleep
	})
	return &waits
}

// Synthetic: a throttled poll must be retried like IN_PROGRESS, with the wait
// growing between polls, until the job completes.
func TestLastAccessedServicesRetriesThrottledPoll(t *testing.T) {
	waits := withLastAccessedPollSettings(t, time.Millisecond, 4*time.Millisecond, time.Second, 4)
	getCalls := 0
	throttled := awsAPIErr(400, "Throttling", "Rate exceeded")
	rt := testRuntime()
	conn := stubAwsConn(t, func(params any) (any, error) {
		switch params.(type) {
		case *iam.GenerateServiceLastAccessedDetailsInput:
			return &iam.GenerateServiceLastAccessedDetailsOutput{JobId: aws.String("job-1")}, nil
		case *iam.GetServiceLastAccessedDetailsInput:
			getCalls++
			switch getCalls {
			case 1:
				return nil, throttled
			case 2:
				return &iam.GetServiceLastAccessedDetailsOutput{
					JobStatus: iamtypes.JobStatusTypeInProgress,
				}, nil
			default:
				return &iam.GetServiceLastAccessedDetailsOutput{
					JobStatus: iamtypes.JobStatusTypeCompleted,
					ServicesLastAccessed: []iamtypes.ServiceLastAccessed{{
						ServiceName:                aws.String("Amazon S3"),
						ServiceNamespace:           aws.String("s3"),
						TotalAuthenticatedEntities: aws.Int32(1),
					}},
				}, nil
			}
		default:
			return nil, fmt.Errorf("unexpected operation %T", params)
		}
	})
	rt.Connection = conn

	got, err := lastAccessedServicesForArn(context.Background(), rt, conn.Iam(""), "arn:aws:iam::123456789012:user/alice")
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, 3, getCalls, "a throttled poll is retried, not returned as a failure")
	require.Len(t, *waits, 2)
	assert.Equal(t, time.Millisecond, (*waits)[0])
	assert.Equal(t, 2*time.Millisecond, (*waits)[1], "the wait grows between polls")
}

// Synthetic: a non-throttle error on the poll is still a failure and is not
// retried.
func TestLastAccessedServicesNonThrottlePollErrorReturnsImmediately(t *testing.T) {
	waits := withLastAccessedPollSettings(t, time.Millisecond, 4*time.Millisecond, time.Second, 4)
	getCalls := 0
	denied := awsAPIErr(403, "AccessDeniedException", "User is not authorized to perform: iam:GetServiceLastAccessedDetails")
	rt := testRuntime()
	conn := stubAwsConn(t, func(params any) (any, error) {
		switch params.(type) {
		case *iam.GenerateServiceLastAccessedDetailsInput:
			return &iam.GenerateServiceLastAccessedDetailsOutput{JobId: aws.String("job-1")}, nil
		case *iam.GetServiceLastAccessedDetailsInput:
			getCalls++
			return nil, denied
		default:
			return nil, fmt.Errorf("unexpected operation %T", params)
		}
	})
	rt.Connection = conn

	_, err := lastAccessedServicesForArn(context.Background(), rt, conn.Iam(""), "arn:aws:iam::123456789012:user/alice")
	require.Error(t, err)
	require.ErrorIs(t, err, denied)
	assert.Equal(t, 1, getCalls)
	assert.Empty(t, *waits)
}

// Synthetic: a throttled generate call is retried with the same backoff.
func TestLastAccessedServicesRetriesThrottledGenerate(t *testing.T) {
	withLastAccessedPollSettings(t, time.Millisecond, 4*time.Millisecond, time.Second, 4)
	generateCalls := 0
	rt := testRuntime()
	conn := stubAwsConn(t, func(params any) (any, error) {
		switch params.(type) {
		case *iam.GenerateServiceLastAccessedDetailsInput:
			generateCalls++
			if generateCalls == 1 {
				return nil, awsAPIErr(400, "Throttling", "Rate exceeded")
			}
			return &iam.GenerateServiceLastAccessedDetailsOutput{JobId: aws.String("job-1")}, nil
		case *iam.GetServiceLastAccessedDetailsInput:
			return &iam.GetServiceLastAccessedDetailsOutput{
				JobStatus: iamtypes.JobStatusTypeCompleted,
			}, nil
		default:
			return nil, fmt.Errorf("unexpected operation %T", params)
		}
	})
	rt.Connection = conn

	got, err := lastAccessedServicesForArn(context.Background(), rt, conn.Iam(""), "arn:aws:iam::123456789012:user/alice")
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Equal(t, 2, generateCalls)
}

// Synthetic: persistent throttling ends at the report deadline rather than
// retrying forever or failing on the first throttle.
func TestLastAccessedServicesPersistentThrottleTimesOut(t *testing.T) {
	waits := withLastAccessedPollSettings(t, 2*time.Millisecond, 4*time.Millisecond, 30*time.Millisecond, 4)
	getCalls := 0
	rt := testRuntime()
	conn := stubAwsConn(t, func(params any) (any, error) {
		switch params.(type) {
		case *iam.GenerateServiceLastAccessedDetailsInput:
			return &iam.GenerateServiceLastAccessedDetailsOutput{JobId: aws.String("job-1")}, nil
		case *iam.GetServiceLastAccessedDetailsInput:
			getCalls++
			return nil, awsAPIErr(400, "Throttling", "Rate exceeded")
		default:
			return nil, fmt.Errorf("unexpected operation %T", params)
		}
	})
	rt.Connection = conn

	_, err := lastAccessedServicesForArn(context.Background(), rt, conn.Iam(""), "arn:aws:iam::123456789012:user/alice")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "timed out waiting for the IAM service last accessed report")
	assert.Greater(t, getCalls, 1)
	require.NotEmpty(t, *waits)
	for _, w := range *waits {
		assert.LessOrEqual(t, w, 4*time.Millisecond, "the wait is capped")
	}
}

// Synthetic: many reports on one connection must not all run at once; the
// semaphore bounds concurrent jobs per connection.
func TestLastAccessedServicesLimitsConcurrentJobsPerConnection(t *testing.T) {
	withLastAccessedPollSettings(t, time.Millisecond, 4*time.Millisecond, time.Second, 2)

	var active, maxActive, jobSeq atomic.Int32
	rt := testRuntime()
	conn := stubAwsConn(t, func(params any) (any, error) {
		switch params.(type) {
		case *iam.GenerateServiceLastAccessedDetailsInput:
			n := active.Add(1)
			for {
				old := maxActive.Load()
				if n <= old || maxActive.CompareAndSwap(old, n) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			return &iam.GenerateServiceLastAccessedDetailsOutput{JobId: aws.String(fmt.Sprintf("job-%d", jobSeq.Add(1)))}, nil
		case *iam.GetServiceLastAccessedDetailsInput:
			active.Add(-1)
			return &iam.GetServiceLastAccessedDetailsOutput{JobStatus: iamtypes.JobStatusTypeCompleted}, nil
		default:
			return nil, fmt.Errorf("unexpected operation %T", params)
		}
	})
	rt.Connection = conn
	svc := conn.Iam("")

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			userRuntime := testRuntime()
			userRuntime.Connection = conn
			_, err := lastAccessedServicesForArn(context.Background(), userRuntime, svc,
				fmt.Sprintf("arn:aws:iam::123456789012:user/user-%d", i))
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	assert.LessOrEqual(t, maxActive.Load(), int32(2), "no more than the per-connection limit of report jobs may run at once")
}
