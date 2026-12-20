// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	sesv2_types "github.com/aws/aws-sdk-go-v2/service/sesv2/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsSes) healthReports() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return sesRegionalJobs(conn, func(region string) ([]any, error) {
		out, err := conn.Sesv2(region).GetHealth(context.Background(), &sesv2.GetHealthInput{})
		if err != nil {
			if sesRegionSkipped(err, region, "GetHealth") {
				return nil, nil
			}
			if _, ok := errors.AsType[*sesv2_types.NotFoundException](err); ok {
				return nil, nil
			}
			return nil, err
		}
		report, err := newMqlAwsSesHealthReport(a.MqlRuntime, conn.AccountId(), region, out)
		if err != nil {
			return nil, err
		}
		return []any{report}, nil
	})
}

func newMqlAwsSesHealthReport(runtime *plugin.Runtime, accountID string, region string, out *sesv2.GetHealthOutput) (*mqlAwsSesHealthReport, error) {
	reportId := "aws.ses.healthReport/" + accountID + "/" + region
	vitals := make([]any, 0, len(out.Vitals))
	for _, v := range out.Vitals {
		vitalId := reportId + "/" + string(v.VitalName)
		issues := make([]any, 0, len(v.Issues))
		for i, issue := range v.Issues {
			res, err := CreateResource(runtime, "aws.ses.healthReport.issue",
				map[string]*llx.RawData{
					"__id":   llx.StringData(vitalId + "/" + strconv.Itoa(i)),
					"title":  llx.StringDataPtr(issue.Title),
					"points": llx.IntDataPtr(issue.Points),
				})
			if err != nil {
				return nil, err
			}
			mqlIssue := res.(*mqlAwsSesHealthReportIssue)
			mqlIssue.region = region
			mqlIssue.recommendationIds = issue.RecommendationIds
			issues = append(issues, mqlIssue)
		}
		res, err := CreateResource(runtime, "aws.ses.healthReport.vital",
			map[string]*llx.RawData{
				"__id":     llx.StringData(vitalId),
				"name":     llx.StringDataPtr(nonEmptyEnum(v.VitalName)),
				"status":   llx.StringDataPtr(nonEmptyEnum(v.Status)),
				"reason":   llx.StringDataPtr(nonEmptyEnum(v.Reason)),
				"score":    llx.IntDataPtr(v.Score),
				"maxScore": llx.IntDataPtr(v.MaxScore),
				"issues":   llx.ArrayData(issues, types.Resource("aws.ses.healthReport.issue")),
			})
		if err != nil {
			return nil, err
		}
		vitals = append(vitals, res)
	}

	res, err := CreateResource(runtime, "aws.ses.healthReport",
		map[string]*llx.RawData{
			"__id":      llx.StringData(reportId),
			"region":    llx.StringData(region),
			"status":    llx.StringDataPtr(nonEmptyEnum(out.Status)),
			"score":     llx.IntDataPtr(out.Score),
			"updatedAt": llx.TimeDataPtr(out.LastUpdatedTimestamp),
			"vitals":    llx.ArrayData(vitals, types.Resource("aws.ses.healthReport.vital")),
		})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSesHealthReport), nil
}

func (a *mqlAwsSesHealthReport) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsSesHealthReportVital) id() (string, error) {
	return a.__id, nil
}

type mqlAwsSesHealthReportIssueInternal struct {
	region            string
	recommendationIds []string
}

func (a *mqlAwsSesHealthReportIssue) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsSesHealthReportIssue) recommendations() ([]any, error) {
	res := []any{}
	if len(a.recommendationIds) == 0 {
		return res, nil
	}
	recs, err := sesRecommendationsList(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return sesRecommendationsByIds(recs, a.region, a.recommendationIds), nil
}

// sesRecommendationsByIds picks the recommendations of the region whose IDs
// are listed, in list order. IDs with no matching recommendation are left
// out.
func sesRecommendationsByIds(recs []any, region string, ids []string) []any {
	byId := map[string]*mqlAwsSesRecommendation{}
	for _, r := range recs {
		rec := r.(*mqlAwsSesRecommendation)
		if rec.Region.Data != region || rec.cacheRecommendationId == "" {
			continue
		}
		byId[rec.cacheRecommendationId] = rec
	}
	res := []any{}
	for _, id := range ids {
		if rec, ok := byId[id]; ok {
			res = append(res, rec)
		}
	}
	return res
}
