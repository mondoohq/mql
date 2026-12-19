// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	sasclient "github.com/alibabacloud-go/sas-20181203/v12/client"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSasContainerImageArgs(t *testing.T) {
	// Synthetic: field names and example values from the DescribeImageList
	// reference; no target showed this.
	body := `{"ImageList":[{"AlarmCount":10,"AlarmStatus":"YES","Digest":"a3521b04","ImageCreate":1636962328000,"ImageId":"bb0175af","ImageSize":157408623,"ImageUpdate":1636974116000,"InstanceId":"cri-a595qp31knh9","RegionId":"cn-hangzhou","RepoName":"opa-test","RepoNamespace":"libssh2","RepoType":"PRIVATE","RiskStatus":"NO","Status":"NORMAL","Tag":"v1","Uuid":"f58681174f944623345379e23b7b","VulCount":1,"VulStatus":"YES"}],"PageInfo":{"TotalCount":1}}`
	var resp sasclient.DescribeImageListResponseBody
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	require.Len(t, resp.ImageList, 1)
	args := sasContainerImageArgs(resp.ImageList[0])

	assert.Equal(t, "alicloud.sas.containerImage/f58681174f944623345379e23b7b", args["__id"].Value)
	assert.Equal(t, int64(1), args["vulCount"].Value)
	assert.Equal(t, int64(10), args["alarmCount"].Value)
	assert.Equal(t, false, args["hasRisks"].Value)
	assert.Equal(t, true, args["hasVulnerabilities"].Value)
	assert.Equal(t, true, args["hasAlarms"].Value)
	assert.Equal(t, int64(157408623), args["sizeBytes"].Value)
	assert.Equal(t, time.UnixMilli(1636962328000).UTC(), *(args["createdAt"].Value.(*time.Time)))
	assert.Equal(t, "PRIVATE", args["repoType"].Value)

	t.Run("unknown size and status are null", func(t *testing.T) {
		// Synthetic: the API reports size 0 when the registry gave none.
		args := sasContainerImageArgs(&sasclient.DescribeImageListResponseBodyImageList{
			Uuid: tea.String("x"), ImageSize: tea.Int64(0),
		})
		assert.Nil(t, args["sizeBytes"].Value)
		assert.Nil(t, args["hasRisks"].Value)
		assert.Nil(t, args["createdAt"].Value)
	})
}

func TestSasYesNo(t *testing.T) {
	// Synthetic: the documented YES/NO values.
	assert.Equal(t, new(true), sasYesNo(tea.String("YES")))
	assert.Equal(t, new(true), sasYesNo(tea.String("yes")))
	assert.Equal(t, new(false), sasYesNo(tea.String("NO")))
	assert.Nil(t, sasYesNo(tea.String("")))
	assert.Nil(t, sasYesNo(tea.String("UNKNOWN")))
	assert.Nil(t, sasYesNo(nil))
}

func TestSasListImageScans(t *testing.T) {
	// Synthetic: two pages of DescribeImageInstances records; no target showed this.
	rec := func(tag string, last int64) *sasclient.DescribeImageInstancesResponseBodyImageInstanceList {
		return &sasclient.DescribeImageInstancesResponseBodyImageInstanceList{
			RegionId: tea.String("cn-hangzhou"), InstanceId: tea.String("cri-1"),
			RepoNamespace: tea.String("ns"), RepoName: tea.String("app"),
			Tag: tea.String(tag), Digest: tea.String("d-" + tag),
			LastSuccessfulScanTime: tea.Int64(last),
		}
	}
	pages := map[int32][]*sasclient.DescribeImageInstancesResponseBodyImageInstanceList{}
	for i := range int(sasImagePageSize) {
		pages[1] = append(pages[1], rec(string(rune('a'+i%26))+string(rune('a'+i/26)), 1))
	}
	pages[2] = []*sasclient.DescribeImageInstancesResponseBodyImageInstanceList{rec("v2", 1796083200000), nil}
	total := int32(len(pages[1]) + len(pages[2]))

	calls := 0
	byKey, err := sasListImageScans(func(page int32) (*sasclient.DescribeImageInstancesResponseBody, error) {
		calls++
		return &sasclient.DescribeImageInstancesResponseBody{
			ImageInstanceList: pages[page],
			PageInfo:          &sasclient.DescribeImageInstancesResponseBodyPageInfo{TotalCount: tea.Int32(total)},
		}, nil
	})
	require.NoError(t, err)
	assert.Equal(t, 2, calls)

	// the key DescribeImageList entries are looked up with
	key := sasImageKey(tea.String("cn-hangzhou"), tea.String("cri-1"), tea.String("ns"), tea.String("app"), tea.String("v2"), tea.String("d-v2"))
	got, ok := byKey[key]
	require.True(t, ok)
	assert.Equal(t, int64(1796083200000), tea.Int64Value(got.LastSuccessfulScanTime))

	other := sasImageKey(tea.String("cn-hangzhou"), tea.String("cri-1"), tea.String("ns"), tea.String("app"), tea.String("v2"), tea.String("d-other"))
	_, ok = byKey[other]
	assert.False(t, ok, "a different digest is a different image")

	t.Run("an error fails the index", func(t *testing.T) {
		_, err := sasListImageScans(func(int32) (*sasclient.DescribeImageInstancesResponseBody, error) {
			return nil, errors.New("boom")
		})
		assert.Error(t, err)
	})
}
