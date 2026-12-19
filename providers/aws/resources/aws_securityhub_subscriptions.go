// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/securityhub"
	shtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsSecurityhub) subscriptions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}

	tasks := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			out, err := conn.Securityhub(region).DescribeSecurityHubV2(context.Background(), &securityhub.DescribeSecurityHubV2Input{})
			if err != nil {
				if Is400AccessDeniedError(err) {
					log.Warn().Str("region", region).Msg("error accessing region for AWS Security Hub subscription")
					return nil, nil
				}
				if isSecurityHubV2NotEnabled(err) || IsServiceNotAvailableInRegionError(err) {
					return nil, nil
				}
				return nil, err
			}
			hubArn := convert.ToValue(out.HubV2Arn)
			if hubArn == "" {
				return nil, nil
			}
			res, err := CreateResource(a.MqlRuntime, "aws.securityhub.subscription",
				map[string]*llx.RawData{
					"__id":            llx.StringData(hubArn),
					"arn":             llx.StringData(hubArn),
					"region":          llx.StringData(region),
					"plan":            llx.StringDataPtr(nonEmptyEnum(out.SecurityHubPlan)),
					"subscribedAt":    llx.TimeDataPtr(parseSecurityHubTime(out.SubscribedAt)),
					"featureStatuses": llx.MapData(securityHubFeatureStatuses(out.Features), types.String),
				})
			if err != nil {
				return nil, err
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}

	poolOfJobs := jobpool.CreatePool(tasks, 5)
	poolOfJobs.Run()
	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	res := []any{}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result)
		}
	}
	return res, nil
}

func (a *mqlAwsSecurityhubSubscription) id() (string, error) {
	return a.Arn.Data, nil
}

// parseSecurityHubTime parses the RFC 3339 timestamp strings Security Hub
// returns. An absent or unparseable value is nil, so the field reads null
// rather than year 1.
func parseSecurityHubTime(s *string) *time.Time {
	if s == nil || *s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, *s)
	if err != nil {
		return nil
	}
	return &t
}

// securityHubFeatureStatuses maps each feature name to its ENABLED or
// DISABLED status. A feature without a status is left out.
func securityHubFeatureStatuses(features map[string]shtypes.FeatureDetail) map[string]any {
	res := make(map[string]any, len(features))
	for name, f := range features {
		if f.FeatureStatus == "" {
			continue
		}
		res[name] = string(f.FeatureStatus)
	}
	return res
}
