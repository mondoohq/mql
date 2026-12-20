// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	sasclient "github.com/alibabacloud-go/sas-20181203/v12/client"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// sasAttackSurfacePageSize is the page size for ListRiskAttackSurfaceAssets,
// whose documented maximum is 200.
const sasAttackSurfacePageSize int32 = 100

// sasAttackSurfaceEcsAssetType and sasAttackSurfaceAlibabaVendor are the asset
// type and vendor codes of an Alibaba Cloud ECS instance.
const (
	sasAttackSurfaceEcsAssetType  int32 = 0
	sasAttackSurfaceAlibabaVendor int32 = 0
)

// mqlAlicloudSasAttackSurfaceAssetInternal records whether the asset is an
// Alibaba Cloud ECS instance, the one kind resolved to a modeled resource.
type mqlAlicloudSasAttackSurfaceAssetInternal struct {
	cacheIsEcs bool
}

// attackSurfaceAssets walks every page of ListRiskAttackSurfaceAssets, the
// assets at the end of attack paths in the latest attack surface analysis.
func (r *mqlAlicloudSas) attackSurfaceAssets() ([]any, error) {
	client, ok, err := r.sasClient()
	if err != nil {
		return nil, err
	}
	if !ok {
		return []any{}, nil
	}

	res := []any{}
	seen := 0
	for page := int32(1); ; page++ {
		resp, err := client.ListRiskAttackSurfaceAssets(&sasclient.ListRiskAttackSurfaceAssetsRequest{
			CurrentPage: tea.Int32(page),
			PageSize:    tea.Int32(sasAttackSurfacePageSize),
		})
		if err != nil {
			return nil, classifyAlicloudError(err, "yundun-sas:ListRiskAttackSurfaceAssets")
		}
		if resp == nil || resp.Body == nil || len(resp.Body.RiskAssets) == 0 {
			break
		}
		for _, a := range resp.Body.RiskAssets {
			seen++
			if a == nil || a.Id == nil {
				log.Debug().Msg("alicloud> skipping Security Center attack surface asset with no id")
				continue
			}
			resource, err := CreateResource(r.MqlRuntime, "alicloud.sas.attackSurfaceAsset", sasAttackSurfaceAssetArgs(a))
			if err != nil {
				return nil, err
			}
			asset := resource.(*mqlAlicloudSasAttackSurfaceAsset)
			asset.cacheIsEcs = sasAttackSurfaceIsEcs(a)
			res = append(res, asset)
		}
		var total *int64
		if resp.Body.PageInfo != nil && resp.Body.PageInfo.TotalCount != nil {
			total = new(int64(*resp.Body.PageInfo.TotalCount))
		}
		if sasPagesDone(seen, len(resp.Body.RiskAssets), int(sasAttackSurfacePageSize), total) {
			break
		}
	}
	return res, nil
}

func (r *mqlAlicloudSasAttackSurfaceAsset) id() (string, error) {
	return "alicloud.sas.attackSurfaceAsset/" + strconv.FormatInt(r.Id.Data, 10), nil
}

// sasAttackSurfaceIsEcs reports whether an attack surface asset is an Alibaba
// Cloud ECS instance with an instance ID to resolve.
func sasAttackSurfaceIsEcs(a *sasclient.ListRiskAttackSurfaceAssetsResponseBodyRiskAssets) bool {
	return a.AssetType != nil && *a.AssetType == sasAttackSurfaceEcsAssetType &&
		a.Vendor != nil && *a.Vendor == sasAttackSurfaceAlibabaVendor &&
		tea.StringValue(a.InstanceId) != "" && tea.StringValue(a.RegionId) != ""
}

// sasAttackSurfaceAssetArgs maps a ListRiskAttackSurfaceAssets entry onto the
// resource fields. The per-level path counts are null when the API reports no
// path statistics.
func sasAttackSurfaceAssetArgs(a *sasclient.ListRiskAttackSurfaceAssetsResponseBodyRiskAssets) map[string]*llx.RawData {
	var high, medium, low *int32
	if s := a.PathStatistics; s != nil {
		high, medium, low = s.HighCnt, s.MediumCnt, s.LowCnt
	}
	return map[string]*llx.RawData{
		"__id":                llx.StringData("alicloud.sas.attackSurfaceAsset/" + strconv.FormatInt(tea.Int64Value(a.Id), 10)),
		"id":                  llx.IntDataPtr(a.Id),
		"assetType":           llx.IntDataPtr(a.AssetType),
		"assetSubType":        llx.IntDataPtr(a.AssetSubType),
		"vendor":              llx.IntDataPtr(a.Vendor),
		"instanceId":          llx.StringDataPtr(a.InstanceId),
		"instanceName":        llx.StringDataPtr(a.InstanceName),
		"regionId":            llx.StringDataPtr(a.RegionId),
		"internetIp":          llx.StringDataPtr(a.InternetIp),
		"intranetIp":          llx.StringDataPtr(a.IntranetIp),
		"riskTags":            llx.ArrayData(sasStrings(a.Tags), types.String),
		"pathCount":           llx.IntDataPtr(a.PathCnt),
		"highRiskPathCount":   llx.IntDataPtr(high),
		"mediumRiskPathCount": llx.IntDataPtr(medium),
		"lowRiskPathCount":    llx.IntDataPtr(low),
	}
}

// ecsInstance resolves the ECS instance behind an Alibaba Cloud ECS asset.
func (r *mqlAlicloudSasAttackSurfaceAsset) ecsInstance() (*mqlAlicloudEcsInstance, error) {
	if !r.cacheIsEcs {
		r.EcsInstance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	instance, err := resolveEcsInstance(r.MqlRuntime, r.RegionId.Data, r.InstanceId.Data)
	if err != nil {
		// the analysis snapshot can outlive the instance
		log.Debug().Err(err).Str("instance", r.InstanceId.Data).
			Msg("alicloud> could not resolve ECS instance behind attack surface asset")
		r.EcsInstance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return instance, nil
}
