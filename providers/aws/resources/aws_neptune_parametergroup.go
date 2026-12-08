// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/neptune"
	neptune_types "github.com/aws/aws-sdk-go-v2/service/neptune/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
)

// neptuneMlIamRoleParameter names the IAM role Neptune ML assumes to reach
// SageMaker and S3.
const neptuneMlIamRoleParameter = "neptune_ml_iam_role"

// isNeptuneParameterGroupFamily reports whether a parameter group family
// belongs to Neptune ("neptune1", "neptune1.4", ...). The Neptune client
// shares the RDS API and also returns Aurora, RDS and DocumentDB groups.
func isNeptuneParameterGroupFamily(family *string) bool {
	return family != nil && strings.HasPrefix(*family, "neptune")
}

func (a *mqlAwsNeptune) clusterParameterGroups() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "neptune", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Neptune(region)
		res := []any{}
		paginator := neptune.NewDescribeDBClusterParameterGroupsPaginator(svc, &neptune.DescribeDBClusterParameterGroupsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, pg := range page.DBClusterParameterGroups {
				if !isNeptuneParameterGroupFamily(pg.DBParameterGroupFamily) {
					continue
				}
				mqlPg, err := CreateResource(a.MqlRuntime, ResourceAwsNeptuneClusterParameterGroup, map[string]*llx.RawData{
					"__id":        llx.StringDataPtr(pg.DBClusterParameterGroupArn),
					"arn":         llx.StringDataPtr(pg.DBClusterParameterGroupArn),
					"name":        llx.StringDataPtr(pg.DBClusterParameterGroupName),
					"family":      llx.StringDataPtr(pg.DBParameterGroupFamily),
					"description": llx.StringDataPtr(pg.Description),
					"region":      llx.StringData(region),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlPg)
			}
		}
		return res, nil
	})
}

type mqlAwsNeptuneClusterParameterGroupInternal struct {
	paramsLock    sync.Mutex
	paramsFetched bool
	params        map[string]any
}

func (a *mqlAwsNeptuneClusterParameterGroup) id() (string, error) {
	return a.Arn.Data, nil
}

// neptuneParameterMap turns described parameters into a name to value map.
// A parameter without a value maps to an empty string.
func neptuneParameterMap(params []neptune_types.Parameter) map[string]any {
	res := make(map[string]any, len(params))
	for _, p := range params {
		if p.ParameterName == nil {
			continue
		}
		res[*p.ParameterName] = convert.ToValue(p.ParameterValue)
	}
	return res
}

func (a *mqlAwsNeptuneClusterParameterGroup) fetchParameters() (map[string]any, error) {
	a.paramsLock.Lock()
	defer a.paramsLock.Unlock()
	if a.paramsFetched {
		return a.params, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Neptune(a.Region.Data)
	name := a.Name.Data
	all := []neptune_types.Parameter{}
	paginator := neptune.NewDescribeDBClusterParametersPaginator(svc, &neptune.DescribeDBClusterParametersInput{
		DBClusterParameterGroupName: &name,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("rds:DescribeDBClusterParameters"))
			}
			return nil, err
		}
		all = append(all, page.Parameters...)
	}
	a.params = neptuneParameterMap(all)
	a.paramsFetched = true
	return a.params, nil
}

func (a *mqlAwsNeptuneClusterParameterGroup) parameters() (map[string]any, error) {
	return a.fetchParameters()
}

func (a *mqlAwsNeptuneClusterParameterGroup) tags() (map[string]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Neptune(a.Region.Data)
	arnVal := a.Arn.Data
	resp, err := svc.ListTagsForResource(context.Background(), &neptune.ListTagsForResourceInput{ResourceName: &arnVal})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return markTagsUnreadable(&a.Tags)
		}
		return nil, err
	}
	tags := map[string]any{}
	for _, t := range resp.TagList {
		if t.Key != nil && t.Value != nil {
			tags[*t.Key] = *t.Value
		}
	}
	return tags, nil
}

func (a *mqlAwsNeptuneClusterParameterGroup) clusters() ([]any, error) {
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsNeptune, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	clusters := obj.(*mqlAwsNeptune).GetClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	res := []any{}
	for _, raw := range clusters.Data {
		c, ok := raw.(*mqlAwsNeptuneCluster)
		if ok && c.Region.Data == a.Region.Data && c.ClusterParameterGroup.Data == a.Name.Data {
			res = append(res, c)
		}
	}
	return res, nil
}

func (a *mqlAwsNeptuneCluster) parameterGroup() (*mqlAwsNeptuneClusterParameterGroup, error) {
	name := a.ClusterParameterGroup.Data
	if name != "" {
		obj, err := CreateResource(a.MqlRuntime, ResourceAwsNeptune, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}
		groups := obj.(*mqlAwsNeptune).GetClusterParameterGroups()
		if groups.Error != nil {
			return nil, groups.Error
		}
		for _, raw := range groups.Data {
			g, ok := raw.(*mqlAwsNeptuneClusterParameterGroup)
			if ok && g.Name.Data == name && g.Region.Data == a.Region.Data {
				return g, nil
			}
		}
	}
	a.ParameterGroup.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// neptuneMlIamRoleArn returns the Neptune ML role ARN from a parameter map,
// or "" when it is unset, malformed, not an IAM role, or in another account.
func neptuneMlIamRoleArn(params map[string]any, accountID string) string {
	raw, _ := params[neptuneMlIamRoleParameter].(string)
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	parsed, err := arn.Parse(raw)
	if err != nil || parsed.Service != "iam" || !strings.HasPrefix(parsed.Resource, "role/") {
		return ""
	}
	if accountID == "" || parsed.AccountID != accountID {
		return ""
	}
	return raw
}

func (a *mqlAwsNeptuneCluster) mlIamRole() (*mqlAwsIamRole, error) {
	pg, err := a.parameterGroup()
	if err != nil {
		return nil, err
	}
	roleArn := ""
	if pg != nil {
		params, err := pg.fetchParameters()
		if err != nil {
			return nil, err
		}
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		roleArn = neptuneMlIamRoleArn(params, conn.AccountId())
	}
	if roleArn == "" {
		a.MlIamRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsIamRole,
		map[string]*llx.RawData{"arn": llx.StringData(roleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}
