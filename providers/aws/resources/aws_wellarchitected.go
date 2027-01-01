// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/wellarchitected"
	watypes "github.com/aws/aws-sdk-go-v2/service/wellarchitected/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsWellarchitected) id() (string, error) {
	return "aws.wellarchitected", nil
}

type mqlAwsWellarchitectedWorkloadInternal struct {
	lazyTags
	cacheOwner *string
}

func (a *mqlAwsWellarchitected) workloads() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegionOrRefused(conn, "wellarchitected", "wellarchitected:ListWorkloads", &a.Workloads, func(ctx context.Context, region string) ([]any, error) {
		res := []any{}
		paginator := wellarchitected.NewListWorkloadsPaginator(conn.WellArchitected(region), &wellarchitected.ListWorkloadsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, workload := range page.WorkloadSummaries {
				mqlWorkload, err := CreateResource(a.MqlRuntime, ResourceAwsWellarchitectedWorkload, map[string]*llx.RawData{
					"__id":              llx.StringDataPtr(workload.WorkloadArn),
					"arn":               llx.StringDataPtr(workload.WorkloadArn),
					"id":                llx.StringDataPtr(workload.WorkloadId),
					"name":              llx.StringDataPtr(workload.WorkloadName),
					"region":            llx.StringData(region),
					"improvementStatus": llx.StringDataPtr(nonEmptyEnum(workload.ImprovementStatus)),
					"lenses":            llx.ArrayData(toInterfaceArr(workload.Lenses), types.String),
					"riskCounts":        wellarchitectedRiskCounts(workload.RiskCounts),
					"updatedAt":         llx.TimeDataPtr(workload.UpdatedAt),
				})
				if err != nil {
					return nil, err
				}
				mqlWorkload.(*mqlAwsWellarchitectedWorkload).cacheOwner = workload.Owner
				res = append(res, mqlWorkload)
			}
		}
		return res, nil
	})
}

// wellarchitectedRiskCounts fills in a zero for every risk that the answer
// leaves out, so that a missing HIGH reads as none. Without any counts the
// field is null.
func wellarchitectedRiskCounts(counts map[string]int32) *llx.RawData {
	if counts == nil {
		return llx.NilData
	}
	res := map[string]any{}
	for _, risk := range watypes.Risk("").Values() {
		res[string(risk)] = int64(0)
	}
	for risk, count := range counts {
		res[risk] = int64(count)
	}
	return llx.MapData(res, types.Int)
}

func (a *mqlAwsWellarchitectedWorkload) owner() (*mqlAwsAccount, error) {
	if convert.ToValue(a.cacheOwner) == "" {
		a.Owner.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsAccount, map[string]*llx.RawData{"id": llx.StringDataPtr(a.cacheOwner)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsAccount), nil
}

func (a *mqlAwsWellarchitectedWorkload) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		resp, err := conn.WellArchitected(a.Region.Data).ListTagsForResource(context.Background(), &wellarchitected.ListTagsForResourceInput{
			WorkloadArn: &a.Arn.Data,
		})
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, errTagsUnreadable
			}
			return nil, err
		}
		return toInterfaceMap(resp.Tags), nil
	})
}
