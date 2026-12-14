// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/memorydb"
	memorydb_types "github.com/aws/aws-sdk-go-v2/service/memorydb/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// memorydbSearchEnabledParameter is the parameter that turns on vector search
// for the clusters of a parameter group. MemoryDB documents `yes` as the
// enabling value.
const memorydbSearchEnabledParameter = "search-enabled"

// --- parameter groups ---

func (a *mqlAwsMemorydb) parameterGroups() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "memorydb", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Memorydb(region)
		res := []any{}
		paginator := memorydb.NewDescribeParameterGroupsPaginator(svc, &memorydb.DescribeParameterGroupsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, pg := range page.ParameterGroups {
				mqlPg, err := CreateResource(a.MqlRuntime, ResourceAwsMemorydbParameterGroup, map[string]*llx.RawData{
					"__id":        llx.StringDataPtr(pg.ARN),
					"arn":         llx.StringDataPtr(pg.ARN),
					"name":        llx.StringDataPtr(pg.Name),
					"family":      llx.StringDataPtr(pg.Family),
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

type mqlAwsMemorydbParameterGroupInternal struct {
	paramsLock    sync.Mutex
	paramsFetched bool
	params        map[string]any
}

func (a *mqlAwsMemorydbParameterGroup) id() (string, error) {
	return a.Arn.Data, nil
}

// memorydbParameterMap turns described parameters into a name to value map.
// A parameter without a value maps to an empty string.
func memorydbParameterMap(params []memorydb_types.Parameter) map[string]any {
	res := make(map[string]any, len(params))
	for _, p := range params {
		if p.Name == nil {
			continue
		}
		res[*p.Name] = convert.ToValue(p.Value)
	}
	return res
}

func (a *mqlAwsMemorydbParameterGroup) fetchParameters() (map[string]any, error) {
	a.paramsLock.Lock()
	defer a.paramsLock.Unlock()
	if a.paramsFetched {
		return a.params, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Memorydb(a.Region.Data)
	name := a.Name.Data
	all := []memorydb_types.Parameter{}
	paginator := memorydb.NewDescribeParametersPaginator(svc, &memorydb.DescribeParametersInput{ParameterGroupName: &name})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("memorydb:DescribeParameters"))
			}
			return nil, err
		}
		all = append(all, page.Parameters...)
	}
	a.params = memorydbParameterMap(all)
	a.paramsFetched = true
	return a.params, nil
}

func (a *mqlAwsMemorydbParameterGroup) parameters() (map[string]any, error) {
	return a.fetchParameters()
}

func (a *mqlAwsMemorydbParameterGroup) tags() (map[string]any, error) {
	return memorydbListTags(a.MqlRuntime, a.Arn.Data, a.Region.Data)
}

func (a *mqlAwsMemorydbParameterGroup) clusters() ([]any, error) {
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsMemorydb, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	clusters := obj.(*mqlAwsMemorydb).GetClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	res := []any{}
	for _, raw := range clusters.Data {
		c, ok := raw.(*mqlAwsMemorydbCluster)
		if ok && c.Region.Data == a.Region.Data && c.ParameterGroupName.Data == a.Name.Data {
			res = append(res, c)
		}
	}
	return res, nil
}

func (a *mqlAwsMemorydbCluster) parameterGroup() (*mqlAwsMemorydbParameterGroup, error) {
	name := a.ParameterGroupName.Data
	if name != "" {
		obj, err := CreateResource(a.MqlRuntime, ResourceAwsMemorydb, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}
		groups := obj.(*mqlAwsMemorydb).GetParameterGroups()
		if groups.Error != nil {
			return nil, groups.Error
		}
		for _, raw := range groups.Data {
			g, ok := raw.(*mqlAwsMemorydbParameterGroup)
			if ok && g.Name.Data == name && g.Region.Data == a.Region.Data {
				return g, nil
			}
		}
	}
	a.ParameterGroup.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// memorydbSearchEnabled reads the search-enabled parameter. ok is false when
// the parameter group has no such parameter, so the answer is unknown.
func memorydbSearchEnabled(params map[string]any) (enabled bool, ok bool) {
	raw, found := params[memorydbSearchEnabledParameter]
	if !found {
		return false, false
	}
	v, isString := raw.(string)
	if !isString {
		return false, false
	}
	return v == "yes", true
}

func (a *mqlAwsMemorydbCluster) vectorSearchEnabled() (bool, error) {
	pg, err := a.parameterGroup()
	if err != nil {
		return false, err
	}
	if pg == nil {
		a.VectorSearchEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	params, err := pg.fetchParameters()
	if err != nil {
		return false, err
	}
	enabled, ok := memorydbSearchEnabled(params)
	if !ok {
		a.VectorSearchEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return enabled, nil
}

// --- multi-Region clusters ---

func (a *mqlAwsMemorydb) multiRegionClusters() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	all, err := perRegion(conn, "memorydb", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Memorydb(region)
		res := []any{}
		paginator := memorydb.NewDescribeMultiRegionClustersPaginator(svc, &memorydb.DescribeMultiRegionClustersInput{
			ShowClusterDetails: convert.ToPtr(true),
		})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, mrc := range page.MultiRegionClusters {
				mqlMrc, err := newMqlAwsMemorydbMultiRegionCluster(a.MqlRuntime, mrc)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlMrc)
			}
		}
		return res, nil
	})
	if err != nil {
		return nil, err
	}
	// Every member Region reports the same multi-Region cluster.
	return dedupeMemorydbMultiRegionClusters(all), nil
}

func dedupeMemorydbMultiRegionClusters(all []any) []any {
	seen := map[string]struct{}{}
	res := []any{}
	for _, raw := range all {
		m, ok := raw.(*mqlAwsMemorydbMultiRegionCluster)
		if !ok {
			continue
		}
		if _, dup := seen[m.Arn.Data]; dup {
			continue
		}
		seen[m.Arn.Data] = struct{}{}
		res = append(res, m)
	}
	return res
}

// memorydbMultiRegionMembers returns the Regions and the regional cluster
// ARNs of a multi-Region cluster.
func memorydbMultiRegionMembers(clusters []memorydb_types.RegionalCluster) (regions []any, arns []string) {
	regions = []any{}
	seen := map[string]struct{}{}
	for _, c := range clusters {
		if r := convert.ToValue(c.Region); r != "" {
			if _, dup := seen[r]; !dup {
				seen[r] = struct{}{}
				regions = append(regions, r)
			}
		}
		if arn := convert.ToValue(c.ARN); arn != "" {
			arns = append(arns, arn)
		}
	}
	return regions, arns
}

func newMqlAwsMemorydbMultiRegionCluster(runtime *plugin.Runtime, mrc memorydb_types.MultiRegionCluster) (*mqlAwsMemorydbMultiRegionCluster, error) {
	regions, arns := memorydbMultiRegionMembers(mrc.Clusters)
	res, err := CreateResource(runtime, ResourceAwsMemorydbMultiRegionCluster, map[string]*llx.RawData{
		"__id":                          llx.StringDataPtr(mrc.ARN),
		"arn":                           llx.StringDataPtr(mrc.ARN),
		"name":                          llx.StringDataPtr(mrc.MultiRegionClusterName),
		"description":                   llx.StringDataPtr(mrc.Description),
		"status":                        llx.StringDataPtr(mrc.Status),
		"engine":                        llx.StringDataPtr(mrc.Engine),
		"engineVersion":                 llx.StringDataPtr(mrc.EngineVersion),
		"nodeType":                      llx.StringDataPtr(mrc.NodeType),
		"numberOfShards":                llx.IntDataPtr(mrc.NumberOfShards),
		"tlsEnabled":                    llx.BoolDataPtr(mrc.TLSEnabled),
		"multiRegionParameterGroupName": llx.StringDataPtr(mrc.MultiRegionParameterGroupName),
		"regions":                       llx.ArrayData(regions, types.String),
	})
	if err != nil {
		return nil, err
	}
	m := res.(*mqlAwsMemorydbMultiRegionCluster)
	m.cacheClusterArns = arns
	return m, nil
}

type mqlAwsMemorydbMultiRegionClusterInternal struct {
	cacheClusterArns []string
}

func (a *mqlAwsMemorydbMultiRegionCluster) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsMemorydbMultiRegionCluster) clusters() ([]any, error) {
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsMemorydb, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	clusters := obj.(*mqlAwsMemorydb).GetClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	want := map[string]struct{}{}
	for _, arn := range a.cacheClusterArns {
		want[arn] = struct{}{}
	}
	res := []any{}
	for _, raw := range clusters.Data {
		c, ok := raw.(*mqlAwsMemorydbCluster)
		if !ok {
			continue
		}
		_, member := want[c.Arn.Data]
		if member || (c.MultiRegionClusterName.Data != "" && c.MultiRegionClusterName.Data == a.Name.Data) {
			res = append(res, c)
		}
	}
	return res, nil
}

func (a *mqlAwsMemorydbCluster) multiRegionCluster() (*mqlAwsMemorydbMultiRegionCluster, error) {
	name := a.MultiRegionClusterName.Data
	if name != "" {
		obj, err := CreateResource(a.MqlRuntime, ResourceAwsMemorydb, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}
		mrcs := obj.(*mqlAwsMemorydb).GetMultiRegionClusters()
		if mrcs.Error != nil {
			return nil, mrcs.Error
		}
		for _, raw := range mrcs.Data {
			if m, ok := raw.(*mqlAwsMemorydbMultiRegionCluster); ok && m.Name.Data == name {
				return m, nil
			}
		}
	}
	a.MultiRegionCluster.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// --- service updates ---

func (a *mqlAwsMemorydb) serviceUpdates() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "memorydb", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Memorydb(region)
		res := []any{}
		paginator := memorydb.NewDescribeServiceUpdatesPaginator(svc, &memorydb.DescribeServiceUpdatesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, u := range page.ServiceUpdates {
				name := convert.ToValue(u.ServiceUpdateName)
				clusterName := convert.ToValue(u.ClusterName)
				mqlUpdate, err := CreateResource(a.MqlRuntime, ResourceAwsMemorydbServiceUpdate, map[string]*llx.RawData{
					"__id":                llx.StringData(memorydbServiceUpdateID(region, name, clusterName)),
					"name":                llx.StringData(name),
					"region":              llx.StringData(region),
					"description":         llx.StringDataPtr(u.Description),
					"type":                llx.StringDataPtr(nonEmptyEnum(u.Type)),
					"status":              llx.StringDataPtr(nonEmptyEnum(u.Status)),
					"engine":              llx.StringDataPtr(u.Engine),
					"nodesUpdated":        llx.StringDataPtr(u.NodesUpdated),
					"releaseDate":         llx.TimeDataPtr(u.ReleaseDate),
					"autoUpdateStartDate": llx.TimeDataPtr(u.AutoUpdateStartDate),
				})
				if err != nil {
					return nil, err
				}
				mu := mqlUpdate.(*mqlAwsMemorydbServiceUpdate)
				mu.cacheClusterName = clusterName
				res = append(res, mu)
			}
		}
		return res, nil
	})
}

// memorydbServiceUpdateID keys a service update by Region, update, and
// cluster: the API reports one row per update and cluster.
func memorydbServiceUpdateID(region, updateName, clusterName string) string {
	return "aws.memorydb.serviceUpdate/" + region + "/" + updateName + "/" + clusterName
}

type mqlAwsMemorydbServiceUpdateInternal struct {
	cacheClusterName string
}

func (a *mqlAwsMemorydbServiceUpdate) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsMemorydbServiceUpdate) cluster() (*mqlAwsMemorydbCluster, error) {
	if a.cacheClusterName != "" {
		obj, err := CreateResource(a.MqlRuntime, ResourceAwsMemorydb, map[string]*llx.RawData{})
		if err != nil {
			return nil, err
		}
		clusters := obj.(*mqlAwsMemorydb).GetClusters()
		if clusters.Error != nil {
			return nil, clusters.Error
		}
		for _, raw := range clusters.Data {
			if c, ok := raw.(*mqlAwsMemorydbCluster); ok && c.Name.Data == a.cacheClusterName && c.Region.Data == a.Region.Data {
				return c, nil
			}
		}
	}
	a.Cluster.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAwsMemorydbCluster) serviceUpdates() ([]any, error) {
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsMemorydb, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	updates := obj.(*mqlAwsMemorydb).GetServiceUpdates()
	if updates.Error != nil {
		return nil, updates.Error
	}
	res := []any{}
	for _, raw := range updates.Data {
		u, ok := raw.(*mqlAwsMemorydbServiceUpdate)
		if ok && u.Region.Data == a.Region.Data && u.cacheClusterName == a.Name.Data {
			res = append(res, u)
		}
	}
	return res, nil
}
