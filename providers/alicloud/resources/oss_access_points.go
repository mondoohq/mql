// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	tea "github.com/alibabacloud-go/tea/tea"
	oss "github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
)

// The largest pages ListAccessPoints accepts, as the SDK documents max-keys:
// 1000 for the access points of the account, 100 for those of one bucket.
const (
	ossAccountAccessPointPageSize = 1000
	ossBucketAccessPointPageSize  = 100
)

// ossListedAccessPoint is one ListAccessPoints entry with the account the page
// names as its owner.
type ossListedAccessPoint struct {
	oss.AccessPoint
	accountID *string
}

// mqlAlicloudOssAccessPointInternal keeps the bucket and VPC the listing named
// and memoizes GetAccessPoint, which backs several fields.
type mqlAlicloudOssAccessPointInternal struct {
	cacheBucket string
	cacheVpcID  string

	detailLock   sync.Mutex
	detailLoaded atomic.Bool
	detail       *oss.GetAccessPointResult
	detailErr    error
}

// listOssAccessPoints walks the ListAccessPoints pages of the account, or of
// one bucket when bucket is set.
func listOssAccessPoints(client *oss.Client, bucket *string, pageSize int64) ([]ossListedAccessPoint, error) {
	return modelStudioTokenList(func(token *string) ([]ossListedAccessPoint, *string, error) {
		resp, err := client.ListAccessPoints(context.Background(), &oss.ListAccessPointsRequest{
			Bucket:            bucket,
			MaxKeys:           pageSize,
			ContinuationToken: token,
		})
		if err != nil || resp == nil {
			return nil, nil, err
		}
		page := make([]ossListedAccessPoint, 0, len(resp.AccessPoints))
		for _, ap := range resp.AccessPoints {
			page = append(page, ossListedAccessPoint{AccessPoint: ap, accountID: resp.AccountId})
		}
		if !tea.BoolValue(resp.IsTruncated) {
			return page, nil, nil
		}
		return page, resp.NextContinuationToken, nil
	})
}

// newOssAccessPoint maps a listed access point to a resource. bucket is the
// bucket the listing was made for, or the listed bucket of that name, and may
// be nil. listedIn is the region whose endpoint answered. An entry that names
// no access point or no bucket yields nil: neither of its detail calls could
// be addressed.
func newOssAccessPoint(runtime *plugin.Runtime, listedIn string, bucket *mqlAlicloudOssBucket, item ossListedAccessPoint) (*mqlAlicloudOssAccessPoint, error) {
	name := strings.TrimSpace(tea.StringValue(item.AccessPointName))
	bucketName := strings.TrimSpace(tea.StringValue(item.Bucket))
	region := listedIn
	if bucket != nil {
		if bucketName == "" {
			bucketName = bucket.Name.Data
		}
		if bucket.Region.Data != "" {
			region = bucket.Region.Data
		}
	}
	if name == "" || bucketName == "" {
		log.Warn().Str("region", listedIn).Str("accessPoint", name).Str("bucket", bucketName).
			Msg("alicloud> skipping an OSS access point listed without a name or a bucket")
		return nil, nil
	}

	// A bucket name is globally unique and an access point belongs to one
	// bucket, so the pair identifies the access point whichever listing found it.
	res, err := CreateResource(runtime, "alicloud.oss.accessPoint", map[string]*llx.RawData{
		"__id":          llx.StringData(bucketName + "/" + name),
		"name":          llx.StringData(name),
		"region":        llx.StringData(region),
		"alias":         llx.StringDataPtr(item.Alias),
		"status":        llx.StringDataPtr(item.Status),
		"networkOrigin": llx.StringDataPtr(item.NetworkOrigin),
		"accountId":     llx.StringDataPtr(item.accountID),
	})
	if err != nil {
		return nil, err
	}
	ap := res.(*mqlAlicloudOssAccessPoint)
	ap.cacheBucket = bucketName
	if item.VpcConfiguration != nil {
		ap.cacheVpcID = strings.TrimSpace(tea.StringValue(item.VpcConfiguration.VpcId))
	}
	if bucket != nil && !ap.Bucket.IsSet() {
		ap.Bucket = plugin.TValue[*mqlAlicloudOssBucket]{Data: bucket, State: plugin.StateIsSet}
	}
	return ap, nil
}

// listedBucketsByName returns the buckets of the account by name. The access
// point listing does not depend on it: when the buckets cannot be listed the
// map is empty, and an access point takes the region of the endpoint that
// listed it.
func (r *mqlAlicloudOss) listedBucketsByName() map[string]*mqlAlicloudOssBucket {
	res := map[string]*mqlAlicloudOssBucket{}
	buckets := r.GetBuckets()
	if buckets.Error != nil {
		log.Debug().Err(buckets.Error).Msg("alicloud> could not list the OSS buckets for the access point listing")
		return res
	}
	for _, entry := range buckets.Data {
		if bucket, ok := entry.(*mqlAlicloudOssBucket); ok && bucket != nil {
			res[bucket.Name.Data] = bucket
		}
	}
	return res
}

// accessPoints lists the access points of the account through every scanned
// region's endpoint. An access point that more than one endpoint returns is
// kept once.
func (r *mqlAlicloudOss) accessPoints() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	regions, err := conn.GetRegions()
	if err != nil {
		return nil, err
	}
	buckets := r.listedBucketsByName()

	res := []any{}
	seen := map[string]struct{}{}
	sweep := newRegionSweep("OSS access point", "oss:ListAccessPoints")
	for _, region := range regions {
		client, err := conn.OssClient(region)
		if err != nil {
			return nil, err
		}
		listed, err := listOssAccessPoints(client, nil, ossAccountAccessPointPageSize)
		if err != nil {
			if err := sweep.failed(region, err); err != nil {
				return nil, err
			}
			continue
		}
		sweep.answered(region)
		for _, item := range listed {
			ap, err := newOssAccessPoint(r.MqlRuntime, region, buckets[strings.TrimSpace(tea.StringValue(item.Bucket))], item)
			if err != nil {
				return nil, err
			}
			if ap == nil {
				continue
			}
			if _, dup := seen[ap.MqlID()]; dup {
				continue
			}
			seen[ap.MqlID()] = struct{}{}
			res = append(res, ap)
		}
	}
	return sweep.result(res, &r.AccessPoints)
}

// accessPoints lists the access points configured for the bucket.
func (a *mqlAlicloudOssBucket) accessPoints() ([]any, error) {
	client, err := a.ossClient()
	if err != nil {
		return nil, err
	}
	listed, err := listOssAccessPoints(client, &a.Name.Data, ossBucketAccessPointPageSize)
	if err != nil {
		return nil, classifyAlicloudError(err, "oss:ListAccessPoints")
	}
	res := make([]any, 0, len(listed))
	for _, item := range listed {
		ap, err := newOssAccessPoint(a.MqlRuntime, a.Region.Data, a, item)
		if err != nil {
			return nil, err
		}
		if ap != nil {
			res = append(res, ap)
		}
	}
	return res, nil
}

func (a *mqlAlicloudOssAccessPoint) ossClient() (*oss.Client, error) {
	conn := a.MqlRuntime.Connection.(*connection.AlicloudConnection)
	return conn.OssClient(a.Region.Data)
}

// bucket resolves the bucket the listing named, when the listing did not
// already carry it.
func (a *mqlAlicloudOssAccessPoint) bucket() (*mqlAlicloudOssBucket, error) {
	if a.cacheBucket == "" {
		a.Bucket.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveOssBucket(a.MqlRuntime, a.cacheBucket)
}

func (a *mqlAlicloudOssAccessPoint) vpc() (*mqlAlicloudVpcNetwork, error) {
	if a.cacheVpcID == "" {
		a.Vpc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveVpcNetwork(a.MqlRuntime, a.Region.Data, a.cacheVpcID)
}

// fetchDetail memoizes GetAccessPoint and its error, so the fields it backs
// share one call.
func (a *mqlAlicloudOssAccessPoint) fetchDetail() (*oss.GetAccessPointResult, error) {
	if a.detailLoaded.Load() {
		return a.detail, a.detailErr
	}
	a.detailLock.Lock()
	defer a.detailLock.Unlock()
	if a.detailLoaded.Load() {
		return a.detail, a.detailErr
	}

	client, err := a.ossClient()
	if err != nil {
		return nil, err
	}
	resp, err := client.GetAccessPoint(context.Background(), &oss.GetAccessPointRequest{
		Bucket:          &a.cacheBucket,
		AccessPointName: &a.Name.Data,
	})
	if err != nil {
		a.detailErr = classifyAlicloudError(err, "oss:GetAccessPoint")
	} else {
		a.detail = resp
	}
	a.detailLoaded.Store(true)
	return a.detail, a.detailErr
}

// detailString returns one optional string of the access point details. A
// value the details do not carry leaves the field null.
func (a *mqlAlicloudOssAccessPoint) detailString(field *plugin.TValue[string], pick func(*oss.GetAccessPointResult) *string) (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || pick(detail) == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *pick(detail), nil
}

func (a *mqlAlicloudOssAccessPoint) arn() (string, error) {
	return a.detailString(&a.Arn, func(d *oss.GetAccessPointResult) *string { return d.AccessPointArn })
}

func (a *mqlAlicloudOssAccessPoint) publicEndpoint() (string, error) {
	return a.detailString(&a.PublicEndpoint, func(d *oss.GetAccessPointResult) *string { return d.PublicEndpoint })
}

func (a *mqlAlicloudOssAccessPoint) internalEndpoint() (string, error) {
	return a.detailString(&a.InternalEndpoint, func(d *oss.GetAccessPointResult) *string { return d.InternalEndpoint })
}

// ossAccessPointCreatedAt reads the creation time of an access point, which
// the service sends as a Unix timestamp in a string. Anything else is nil.
func ossAccessPointCreatedAt(raw *string) *time.Time {
	if raw == nil {
		return nil
	}
	v, err := strconv.ParseInt(strings.TrimSpace(*raw), 10, 64)
	if err != nil {
		return nil
	}
	return epochAuto(&v)
}

func (a *mqlAlicloudOssAccessPoint) createdAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	var created *time.Time
	if detail != nil {
		created = ossAccessPointCreatedAt(detail.CreationDate)
	}
	if created == nil {
		a.CreatedAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return created, nil
}

func (a *mqlAlicloudOssAccessPoint) blockPublicAccess() (bool, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return false, err
	}
	if detail == nil || detail.PublicAccessBlockConfiguration == nil {
		a.BlockPublicAccess.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	// The SDK documents false as the default of an absent element.
	return tea.BoolValue(detail.PublicAccessBlockConfiguration.BlockPublicAccess), nil
}

// ossAccessPointPolicyAbsent reports whether a GetAccessPointPolicy error says
// the access point has no policy. The SDK names no error code for that answer,
// so none is matched here: a 404 counts, except with the two codes the SDK's
// own tests show for a bucket or an access point that does not exist. Those
// stay errors, and so does every other status.
func ossAccessPointPolicyAbsent(err error) bool {
	var svcErr *oss.ServiceError
	if !errors.As(err, &svcErr) || svcErr.StatusCode != http.StatusNotFound {
		return false
	}
	switch svcErr.Code {
	case "NoSuchBucket", "NoSuchAccessPoint":
		return false
	}
	return true
}

func (a *mqlAlicloudOssAccessPoint) policy() (string, error) {
	client, err := a.ossClient()
	if err != nil {
		return "", err
	}
	resp, err := client.GetAccessPointPolicy(context.Background(), &oss.GetAccessPointPolicyRequest{
		Bucket:          &a.cacheBucket,
		AccessPointName: &a.Name.Data,
	})
	if err != nil {
		if ossAccessPointPolicyAbsent(err) {
			return "", nil
		}
		return "", classifyAlicloudError(err, "oss:GetAccessPointPolicy")
	}
	if resp == nil {
		return "", nil
	}
	return resp.Body, nil
}

func (a *mqlAlicloudOssAccessPoint) policyStatements() ([]any, error) {
	statements, _, _, err := ossReadPolicyStatements(a.GetPolicy())
	if err != nil {
		return nil, err
	}
	return newPolicyStatements(a.MqlRuntime, "oss-access-point/"+a.MqlID(), statements)
}

func (a *mqlAlicloudOssAccessPoint) hasWildcardPolicy() (bool, error) {
	statements, attached, _, err := ossReadPolicyStatements(a.GetPolicy())
	if err != nil {
		return false, err
	}
	if !attached {
		a.HasWildcardPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return ossPolicyHasWildcardGrant(statements), nil
}

func (a *mqlAlicloudOssAccessPoint) externalPrincipals() ([]any, error) {
	statements, attached, _, err := ossReadPolicyStatements(a.GetPolicy())
	if err != nil {
		return nil, err
	}
	owner := strings.TrimSpace(a.AccountId.Data)
	if !attached || a.AccountId.IsNull() || owner == "" {
		// without the account every principal would count as external
		a.ExternalPrincipals.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	external, err := ossExternalPrincipals(statements, owner, func() (map[string]struct{}, error) {
		return ramUserIDs(a.MqlRuntime)
	})
	if err != nil {
		return nil, err
	}
	return strsToAny(external), nil
}
