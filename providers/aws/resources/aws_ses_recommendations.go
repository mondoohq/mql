// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"

	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	sesv2_types "github.com/aws/aws-sdk-go-v2/service/sesv2/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
)

// sesRegionalJobs runs fetch in every enabled region and concatenates the
// results. fetch handles its own partial-result rules.
func sesRegionalJobs(conn *connection.AwsConnection, fetch func(region string) ([]any, error)) ([]any, error) {
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}
	tasks := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		tasks = append(tasks, jobpool.NewJob(func() (jobpool.JobResult, error) {
			res, err := fetch(region)
			if err != nil {
				return nil, err
			}
			return jobpool.JobResult(res), nil
		}))
	}
	pool := jobpool.CreatePool(tasks, 5)
	pool.Run()
	if pool.HasErrors() {
		return nil, pool.GetErrors()
	}
	res := []any{}
	for i := range pool.Jobs {
		if pool.Jobs[i].Result != nil {
			res = append(res, pool.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

// sesRegionSkipped reports whether a per-region SES call failed in a way that
// leaves the region out of the result instead of failing the whole list.
func sesRegionSkipped(err error, region string, op string) bool {
	if Is400AccessDeniedError(err) {
		log.Warn().Str("region", region).Str("operation", op).Msg("error accessing region for AWS SES")
		return true
	}
	if IsServiceNotAvailableInRegionError(err) {
		log.Debug().Str("region", region).Msg("SES service not available in region")
		return true
	}
	return false
}

func (a *mqlAwsSes) recommendations() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return sesRegionalJobs(conn, func(region string) ([]any, error) {
		res := []any{}
		paginator := sesv2.NewListRecommendationsPaginator(conn.Sesv2(region), &sesv2.ListRecommendationsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				if sesRegionSkipped(err, region, "ListRecommendations") {
					return res, nil
				}
				return nil, err
			}
			for _, r := range page.Recommendations {
				mqlRec, err := newMqlAwsSesRecommendation(a.MqlRuntime, region, r)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlRec)
			}
		}
		return res, nil
	})
}

// sesRecommendationId keys a recommendation by its ID. SES documents the ID
// as present "when available", so a recommendation without one is keyed by
// the region, type, resource, and creation time that tell it apart.
func sesRecommendationId(region string, r sesv2_types.Recommendation) string {
	if id := convert.ToValue(r.RecommendationId); id != "" {
		return "aws.ses.recommendation/" + region + "/" + id
	}
	created := ""
	if r.CreatedTimestamp != nil {
		created = r.CreatedTimestamp.UTC().Format("20060102T150405.000000000Z")
	}
	return strings.Join([]string{
		"aws.ses.recommendation", region, string(r.Type), convert.ToValue(r.ResourceArn),
		convert.ToValue(r.Description), created,
	}, "/")
}

// sesIdentityArnFrom returns the ARN when it names an SES email identity,
// and "" for any other resource.
func sesIdentityArnFrom(resourceArn string) string {
	if strings.HasPrefix(resourceArn, "arn:") && strings.Contains(resourceArn, ":ses:") &&
		strings.Contains(resourceArn, ":identity/") {
		return resourceArn
	}
	return ""
}

type mqlAwsSesRecommendationInternal struct {
	cacheRecommendationId string
}

func newMqlAwsSesRecommendation(runtime *plugin.Runtime, region string, r sesv2_types.Recommendation) (*mqlAwsSesRecommendation, error) {
	resource, err := CreateResource(runtime, "aws.ses.recommendation",
		map[string]*llx.RawData{
			"__id":        llx.StringData(sesRecommendationId(region, r)),
			"id":          llx.StringDataPtr(r.RecommendationId),
			"region":      llx.StringData(region),
			"title":       llx.StringDataPtr(r.Title),
			"description": llx.StringDataPtr(r.Description),
			"type":        llx.StringDataPtr(nonEmptyEnum(r.Type)),
			"impact":      llx.StringDataPtr(nonEmptyEnum(r.Impact)),
			"status":      llx.StringDataPtr(nonEmptyEnum(r.Status)),
			"vital":       llx.StringDataPtr(nonEmptyEnum(r.Vital)),
			"resourceArn": llx.StringDataPtr(r.ResourceArn),
			"createdAt":   llx.TimeDataPtr(r.CreatedTimestamp),
			"updatedAt":   llx.TimeDataPtr(r.LastUpdatedTimestamp),
		})
	if err != nil {
		return nil, err
	}
	rec := resource.(*mqlAwsSesRecommendation)
	rec.cacheRecommendationId = convert.ToValue(r.RecommendationId)
	return rec, nil
}

func (a *mqlAwsSesRecommendation) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsSesRecommendation) identity() (*mqlAwsSesIdentity, error) {
	identityArn := sesIdentityArnFrom(a.ResourceArn.Data)
	if identityArn == "" {
		a.Identity.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.ses.identity",
		map[string]*llx.RawData{"arn": llx.StringData(identityArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSesIdentity), nil
}

// sesRecommendationsList returns the account's recommendations from the
// cached aws.ses list, so reverse lookups do not repeat the list calls.
func sesRecommendationsList(runtime *plugin.Runtime) ([]any, error) {
	obj, err := CreateResource(runtime, "aws.ses", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	recs := obj.(*mqlAwsSes).GetRecommendations()
	if recs.Error != nil {
		return nil, recs.Error
	}
	return recs.Data, nil
}

func (a *mqlAwsSesIdentity) recommendations() ([]any, error) {
	recs, err := sesRecommendationsList(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, r := range recs {
		rec := r.(*mqlAwsSesRecommendation)
		if rec.ResourceArn.Data != "" && rec.ResourceArn.Data == a.Arn.Data {
			res = append(res, rec)
		}
	}
	return res, nil
}
