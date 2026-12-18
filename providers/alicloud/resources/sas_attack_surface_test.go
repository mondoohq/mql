// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	sasclient "github.com/alibabacloud-go/sas-20181203/v12/client"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSasAttackSurfaceAssetArgs(t *testing.T) {
	// Synthetic: field names and example values from the
	// ListRiskAttackSurfaceAssets reference; no target showed this.
	body := `{"RiskAssets":[{"AssetSubType":100,"AssetType":0,"Id":1024,"InstanceId":"i-bp1g6wxdwps7s9dz","InstanceName":"web-1","InternetIp":"116.12.0.1","IntranetIp":"192.168.0.1","PathCnt":5,"PathStatistics":{"HighCnt":2,"MediumCnt":1,"LowCnt":2},"RegionId":"cn-hangzhou","Tags":["exposed",""],"Uuid":"dd803d9e","Vendor":0}],"PageInfo":{"TotalCount":1}}`
	var resp sasclient.ListRiskAttackSurfaceAssetsResponseBody
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	require.Len(t, resp.RiskAssets, 1)
	a := resp.RiskAssets[0]
	args := sasAttackSurfaceAssetArgs(a)

	assert.Equal(t, "alicloud.sas.attackSurfaceAsset/1024", args["__id"].Value)
	assert.Equal(t, int64(5), args["pathCount"].Value)
	assert.Equal(t, int64(2), args["highRiskPathCount"].Value)
	assert.Equal(t, int64(1), args["mediumRiskPathCount"].Value)
	assert.Equal(t, int64(2), args["lowRiskPathCount"].Value)
	assert.Equal(t, int64(100), args["assetSubType"].Value)
	assert.Equal(t, []any{"exposed"}, args["riskTags"].Value)
	assert.True(t, sasAttackSurfaceIsEcs(a))

	t.Run("absent path statistics are null, not zero", func(t *testing.T) {
		args := sasAttackSurfaceAssetArgs(&sasclient.ListRiskAttackSurfaceAssetsResponseBodyRiskAssets{Id: tea.Int64(1)})
		assert.Nil(t, args["highRiskPathCount"].Value)
		assert.Nil(t, args["lowRiskPathCount"].Value)
	})
}

func TestSasAttackSurfaceIsEcs(t *testing.T) {
	// Synthetic: asset type and vendor codes from the reference.
	ecs := func(assetType, vendor int32) *sasclient.ListRiskAttackSurfaceAssetsResponseBodyRiskAssets {
		return &sasclient.ListRiskAttackSurfaceAssetsResponseBodyRiskAssets{
			AssetType: tea.Int32(assetType), Vendor: tea.Int32(vendor),
			InstanceId: tea.String("i-1"), RegionId: tea.String("cn-hangzhou"),
		}
	}
	assert.True(t, sasAttackSurfaceIsEcs(ecs(0, 0)))
	assert.False(t, sasAttackSurfaceIsEcs(ecs(3, 0)), "RDS is not ECS")
	assert.False(t, sasAttackSurfaceIsEcs(ecs(0, 7)), "a server at AWS has no ECS instance")
	assert.False(t, sasAttackSurfaceIsEcs(&sasclient.ListRiskAttackSurfaceAssetsResponseBodyRiskAssets{Vendor: tea.Int32(0)}), "absent asset type is not ECS")
	noRegion := ecs(0, 0)
	noRegion.RegionId = nil
	assert.False(t, sasAttackSurfaceIsEcs(noRegion))
}
