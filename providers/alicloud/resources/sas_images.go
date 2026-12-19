// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"sync"
	"time"

	sasclient "github.com/alibabacloud-go/sas-20181203/v12/client"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// sasImagePageSize is the page size for the image listings. It is the APIs'
// documented default, so a server that caps the page size cannot return a
// short page that reads as the end of the walk.
const sasImagePageSize int32 = 20

// mqlAlicloudSasContainerImageInternal keeps what an image needs to resolve
// its registry and to find its scan record.
type mqlAlicloudSasContainerImageInternal struct {
	cacheInstanceID string
	cacheScanKey    string
	scans           *sasImageScanIndex
}

// sasImageScanIndex holds the DescribeImageInstances records of the account,
// keyed by sasImageKey, read once on first use and shared by every image.
// DescribeImageList does not report scan times or deployment, and the two
// APIs do not share a documented image identifier, so the records are joined
// on registry, repository, tag and digest.
type sasImageScanIndex struct {
	client *sasclient.Client
	once   sync.Once
	byKey  map[string]*sasclient.DescribeImageInstancesResponseBodyImageInstanceList
	err    error
}

// sasImageKey builds the join key of an image across the two image APIs.
func sasImageKey(region, instanceID, namespace, repo, tag, digest *string) string {
	return strings.Join([]string{
		tea.StringValue(region),
		tea.StringValue(instanceID),
		tea.StringValue(namespace),
		tea.StringValue(repo),
		tea.StringValue(tag),
		tea.StringValue(digest),
	}, "\x00")
}

func (x *sasImageScanIndex) lookup(key string) (*sasclient.DescribeImageInstancesResponseBodyImageInstanceList, error) {
	x.once.Do(func() {
		x.byKey, x.err = sasListImageScans(func(page int32) (*sasclient.DescribeImageInstancesResponseBody, error) {
			resp, err := x.client.DescribeImageInstances(&sasclient.DescribeImageInstancesRequest{
				CurrentPage: tea.Int32(page),
				PageSize:    tea.Int32(sasImagePageSize),
			})
			if err != nil {
				return nil, classifyAlicloudError(err, "yundun-sas:DescribeImageInstances")
			}
			if resp == nil {
				return nil, nil
			}
			return resp.Body, nil
		})
	})
	if x.err != nil {
		return nil, x.err
	}
	return x.byKey[key], nil
}

// sasListImageScans walks every page of DescribeImageInstances through fetch
// and indexes the records by sasImageKey. When two records share a key the
// first is kept.
func sasListImageScans(fetch func(page int32) (*sasclient.DescribeImageInstancesResponseBody, error)) (map[string]*sasclient.DescribeImageInstancesResponseBodyImageInstanceList, error) {
	res := map[string]*sasclient.DescribeImageInstancesResponseBodyImageInstanceList{}
	seen := 0
	for page := int32(1); ; page++ {
		body, err := fetch(page)
		if err != nil {
			return nil, err
		}
		if body == nil || len(body.ImageInstanceList) == 0 {
			break
		}
		for _, img := range body.ImageInstanceList {
			seen++
			if img == nil {
				continue
			}
			key := sasImageKey(img.RegionId, img.InstanceId, img.RepoNamespace, img.RepoName, img.Tag, img.Digest)
			if _, ok := res[key]; !ok {
				res[key] = img
			}
		}
		var total *int64
		if body.PageInfo != nil && body.PageInfo.TotalCount != nil {
			total = new(int64(*body.PageInfo.TotalCount))
		}
		if sasPagesDone(seen, len(body.ImageInstanceList), int(sasImagePageSize), total) {
			break
		}
	}
	return res, nil
}

// containerImages walks every page of DescribeImageList, the image inventory
// of the account.
func (r *mqlAlicloudSas) containerImages() ([]any, error) {
	client, ok, err := r.sasClient()
	if err != nil {
		return nil, err
	}
	if !ok {
		return []any{}, nil
	}

	scans := &sasImageScanIndex{client: client}
	res := []any{}
	seen := 0
	for page := int32(1); ; page++ {
		resp, err := client.DescribeImageList(&sasclient.DescribeImageListRequest{
			CurrentPage: tea.Int32(page),
			PageSize:    tea.Int32(sasImagePageSize),
		})
		if err != nil {
			return nil, classifyAlicloudError(err, "yundun-sas:DescribeImageList")
		}
		if resp == nil || resp.Body == nil || len(resp.Body.ImageList) == 0 {
			break
		}
		for _, img := range resp.Body.ImageList {
			seen++
			if img == nil || tea.StringValue(img.Uuid) == "" {
				log.Debug().Msg("alicloud> skipping Security Center image with no uuid")
				continue
			}
			resource, err := CreateResource(r.MqlRuntime, "alicloud.sas.containerImage", sasContainerImageArgs(img))
			if err != nil {
				return nil, err
			}
			image := resource.(*mqlAlicloudSasContainerImage)
			image.cacheInstanceID = tea.StringValue(img.InstanceId)
			image.cacheScanKey = sasImageKey(img.RegionId, img.InstanceId, img.RepoNamespace, img.RepoName, img.Tag, img.Digest)
			image.scans = scans
			res = append(res, image)
		}
		var total *int64
		if resp.Body.PageInfo != nil && resp.Body.PageInfo.TotalCount != nil {
			total = new(int64(*resp.Body.PageInfo.TotalCount))
		}
		if sasPagesDone(seen, len(resp.Body.ImageList), int(sasImagePageSize), total) {
			break
		}
	}
	return res, nil
}

func (r *mqlAlicloudSasContainerImage) id() (string, error) {
	return "alicloud.sas.containerImage/" + r.Uuid.Data, nil
}

// sasYesNo decodes the YES/NO status flags of the image APIs. Any other value,
// including an absent one, is nil.
func sasYesNo(v *string) *bool {
	switch strings.ToUpper(strings.TrimSpace(tea.StringValue(v))) {
	case "YES":
		return new(true)
	case "NO":
		return new(false)
	}
	return nil
}

// sasPositive returns v when it is above zero and nil otherwise, for values the
// API reports as 0 when it does not know them.
func sasPositive(v *int64) *int64 {
	if v == nil || *v <= 0 {
		return nil
	}
	return v
}

// sasContainerImageArgs maps a DescribeImageList entry onto the resource fields.
func sasContainerImageArgs(img *sasclient.DescribeImageListResponseBodyImageList) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":               llx.StringData("alicloud.sas.containerImage/" + tea.StringValue(img.Uuid)),
		"uuid":               llx.StringDataPtr(img.Uuid),
		"imageId":            llx.StringDataPtr(img.ImageId),
		"digest":             llx.StringDataPtr(img.Digest),
		"repoNamespace":      llx.StringDataPtr(img.RepoNamespace),
		"repoName":           llx.StringDataPtr(img.RepoName),
		"repoType":           llx.StringDataPtr(img.RepoType),
		"tag":                llx.StringDataPtr(img.Tag),
		"regionId":           llx.StringDataPtr(img.RegionId),
		"status":             llx.StringDataPtr(img.Status),
		"vulCount":           llx.IntDataPtr(img.VulCount),
		"alarmCount":         llx.IntDataPtr(img.AlarmCount),
		"hasRisks":           llx.BoolDataPtr(sasYesNo(img.RiskStatus)),
		"hasVulnerabilities": llx.BoolDataPtr(sasYesNo(img.VulStatus)),
		"hasAlarms":          llx.BoolDataPtr(sasYesNo(img.AlarmStatus)),
		"sizeBytes":          llx.IntDataPtr(sasPositive(img.ImageSize)),
		"createdAt":          llx.TimeDataPtr(epochAuto(img.ImageCreate)),
		"updatedAt":          llx.TimeDataPtr(epochAuto(img.ImageUpdate)),
	}
}

// registry resolves the Container Registry Enterprise Edition instance holding
// the image. Only Enterprise Edition instance IDs (cri-) name a modeled
// registry; Default Edition and third-party registries have none.
func (r *mqlAlicloudSasContainerImage) registry() (*mqlAlicloudAcrInstance, error) {
	if !strings.HasPrefix(r.cacheInstanceID, "cri-") || r.RegionId.Data == "" {
		r.Registry.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "alicloud.acr.instance", map[string]*llx.RawData{
		"instanceId": llx.StringData(r.cacheInstanceID),
		"regionId":   llx.StringData(r.RegionId.Data),
	})
	if err != nil {
		log.Debug().Err(err).Str("instance", r.cacheInstanceID).
			Msg("alicloud> could not resolve the registry of a Security Center image")
		r.Registry.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return res.(*mqlAlicloudAcrInstance), nil
}

func (r *mqlAlicloudSasContainerImage) scanRecord() (*sasclient.DescribeImageInstancesResponseBodyImageInstanceList, error) {
	if r.scans == nil {
		return nil, nil
	}
	return r.scans.lookup(r.cacheScanKey)
}

func (r *mqlAlicloudSasContainerImage) deployed() (bool, error) {
	rec, err := r.scanRecord()
	if err != nil {
		return false, err
	}
	if rec == nil || rec.Deployed == nil {
		r.Deployed.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *rec.Deployed == 1, nil
}

func (r *mqlAlicloudSasContainerImage) lastScanAt() (*time.Time, error) {
	rec, err := r.scanRecord()
	if err != nil {
		return nil, err
	}
	var t *time.Time
	if rec != nil {
		t = epochAuto(rec.LastScanTime)
	}
	if t == nil {
		r.LastScanAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (r *mqlAlicloudSasContainerImage) lastSuccessfulScanAt() (*time.Time, error) {
	rec, err := r.scanRecord()
	if err != nil {
		return nil, err
	}
	var t *time.Time
	if rec != nil {
		t = epochAuto(rec.LastSuccessfulScanTime)
	}
	if t == nil {
		r.LastSuccessfulScanAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}
