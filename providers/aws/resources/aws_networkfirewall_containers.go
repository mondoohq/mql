// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/service/networkfirewall"
	nftypes "github.com/aws/aws-sdk-go-v2/service/networkfirewall/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsNetworkfirewall) containerAssociations() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}

	tasks := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		tasks = append(tasks, jobpool.NewJob(func() (jobpool.JobResult, error) {
			svc := conn.NetworkFirewall(region)
			ctx := context.Background()
			res := []any{}
			paginator := networkfirewall.NewListContainerAssociationsPaginator(svc, &networkfirewall.ListContainerAssociationsInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS Network Firewall container associations")
						return jobpool.JobResult(res), nil
					}
					if IsServiceNotAvailableInRegionError(err) {
						return jobpool.JobResult(res), nil
					}
					return nil, err
				}
				for _, summary := range page.ContainerAssociations {
					detail, err := svc.DescribeContainerAssociation(ctx, &networkfirewall.DescribeContainerAssociationInput{
						ContainerAssociationArn: summary.Arn,
					})
					if err != nil {
						if Is400AccessDeniedError(err) {
							log.Warn().Str("region", region).Msg("error describing AWS Network Firewall container association")
							return jobpool.JobResult(res), nil
						}
						if _, ok := errors.AsType[*nftypes.ResourceNotFoundException](err); ok {
							continue
						}
						return nil, err
					}
					mqlAssoc, err := newMqlAwsNetworkfirewallContainerAssociation(a.MqlRuntime, region, detail)
					if err != nil {
						return nil, err
					}
					res = append(res, mqlAssoc)
				}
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

func newMqlAwsNetworkfirewallContainerAssociation(runtime *plugin.Runtime, region string, d *networkfirewall.DescribeContainerAssociationOutput) (*mqlAwsNetworkfirewallContainerAssociation, error) {
	assocArn := convert.ToValue(d.ContainerAssociationArn)
	configs := make([]any, 0, len(d.ContainerMonitoringConfigurations))
	for i, c := range d.ContainerMonitoringConfigurations {
		clusterArn := convert.ToValue(c.ClusterArn)
		res, err := CreateResource(runtime, "aws.networkfirewall.containerAssociation.monitoringConfiguration",
			map[string]*llx.RawData{
				"__id":                  llx.StringData(assocArn + "/monitoring/" + strconv.Itoa(i) + "/" + clusterArn),
				"attributeFilters":      llx.ArrayData(nfContainerAttributeFilters(c.AttributeFilters), types.Dict),
				"attributeFilterGroups": llx.ArrayData(nfContainerAttributeFilterGroups(c.AttributeFilterGroups), types.Dict),
			})
		if err != nil {
			return nil, err
		}
		mqlConfig := res.(*mqlAwsNetworkfirewallContainerAssociationMonitoringConfiguration)
		mqlConfig.cacheClusterArn = clusterArn
		mqlConfig.cacheMonitoringType = d.Type
		configs = append(configs, mqlConfig)
	}

	res, err := CreateResource(runtime, "aws.networkfirewall.containerAssociation",
		map[string]*llx.RawData{
			"__id":                     llx.StringData(assocArn),
			"arn":                      llx.StringData(assocArn),
			"name":                     llx.StringDataPtr(d.ContainerAssociationName),
			"description":              llx.StringDataPtr(d.Description),
			"region":                   llx.StringData(region),
			"type":                     nfEnumData(string(d.Type)),
			"status":                   nfEnumData(string(d.Status)),
			"resolvedCidrCount":        llx.IntDataPtr(d.ResolvedCidrCount),
			"lastUpdatedAt":            llx.TimeDataPtr(d.LastUpdatedTime),
			"monitoringConfigurations": llx.ArrayData(configs, types.Resource("aws.networkfirewall.containerAssociation.monitoringConfiguration")),
			"tags":                     llx.MapData(nfTagsToMap(d.Tags), types.String),
		})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsNetworkfirewallContainerAssociation), nil
}

func nfContainerAttributeFilters(filters []nftypes.ContainerAttribute) []any {
	res := make([]any, 0, len(filters))
	for _, f := range filters {
		res = append(res, map[string]any{
			"key":   convert.ToValue(f.Key),
			"value": convert.ToValue(f.Value),
		})
	}
	return res
}

func nfContainerAttributeFilterGroups(groups []nftypes.ContainerAttributeFilterGroup) []any {
	res := make([]any, 0, len(groups))
	for _, g := range groups {
		filters := make([]any, 0, len(g.AttributeFilters))
		for _, f := range g.AttributeFilters {
			filters = append(filters, map[string]any{
				"key":     convert.ToValue(f.Key),
				"value":   convert.ToValue(f.Value),
				"negated": convert.ToValue(f.Negated),
			})
		}
		res = append(res, map[string]any{"attributeFilters": filters})
	}
	return res
}

func (a *mqlAwsNetworkfirewallContainerAssociation) id() (string, error) {
	return a.Arn.Data, nil
}

// ruleGroups lists the rule groups of the association's region whose IP set
// references name the association.
func (a *mqlAwsNetworkfirewallContainerAssociation) ruleGroups() ([]any, error) {
	obj, err := CreateResource(a.MqlRuntime, "aws.networkfirewall", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	groups := obj.(*mqlAwsNetworkfirewall).GetRuleGroups()
	if groups.Error != nil {
		return nil, groups.Error
	}
	res := []any{}
	for _, raw := range groups.Data {
		rg := raw.(*mqlAwsNetworkfirewallRulegroup)
		if rg.Region.Data != a.Region.Data {
			continue
		}
		if nfReferenceSetsName(rg.ReferenceSets.Data, a.Arn.Data) {
			res = append(res, rg)
		}
	}
	return res, nil
}

// nfReferenceSetsName reports whether a rule group's reference sets, as
// stored in its referenceSets field, include the ARN.
func nfReferenceSetsName(referenceSets []any, wantArn string) bool {
	if wantArn == "" {
		return false
	}
	for _, raw := range referenceSets {
		entry, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if ref, _ := entry["referenceArn"].(string); ref == wantArn {
			return true
		}
	}
	return false
}

type mqlAwsNetworkfirewallContainerAssociationMonitoringConfigurationInternal struct {
	cacheClusterArn     string
	cacheMonitoringType nftypes.ContainerMonitoringType
}

func (a *mqlAwsNetworkfirewallContainerAssociationMonitoringConfiguration) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsNetworkfirewallContainerAssociationMonitoringConfiguration) ecsCluster() (*mqlAwsEcsCluster, error) {
	if a.cacheMonitoringType != nftypes.ContainerMonitoringTypeEcs || a.cacheClusterArn == "" {
		a.EcsCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsEcs, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	clusters := obj.(*mqlAwsEcs).GetClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	for _, raw := range clusters.Data {
		c := raw.(*mqlAwsEcsCluster)
		if c.Arn.Data == a.cacheClusterArn {
			return c, nil
		}
	}
	a.EcsCluster.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAwsNetworkfirewallContainerAssociationMonitoringConfiguration) eksCluster() (*mqlAwsEksCluster, error) {
	if a.cacheMonitoringType != nftypes.ContainerMonitoringTypeEks || a.cacheClusterArn == "" {
		a.EksCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsEks, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	clusters := obj.(*mqlAwsEks).GetClusters()
	if clusters.Error != nil {
		return nil, clusters.Error
	}
	for _, raw := range clusters.Data {
		c := raw.(*mqlAwsEksCluster)
		if c.Arn.Data == a.cacheClusterArn {
			return c, nil
		}
	}
	a.EksCluster.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
