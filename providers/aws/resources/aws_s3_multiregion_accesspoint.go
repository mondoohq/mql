// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3control"
	s3controltypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
)

// multiRegionAccessPointRegion answers every control plane request for
// Multi-Region Access Points, whatever Regions their buckets are in.
const multiRegionAccessPointRegion = "us-west-2"

type mqlAwsS3controlMultiRegionAccessPointInternal struct {
	cachePublicAccessBlock *s3controltypes.PublicAccessBlockConfiguration
	cacheBuckets           []string
}

// ownedMultiRegionBuckets returns the names of the buckets that belong to the
// account. A Multi-Region Access Point can also front buckets of other
// accounts, which the account cannot look up.
func ownedMultiRegionBuckets(regions []s3controltypes.RegionReport, accountID string) []string {
	res := []string{}
	for _, r := range regions {
		if name := aws.ToString(r.Bucket); name != "" && aws.ToString(r.BucketAccountId) == accountID {
			res = append(res, name)
		}
	}
	return res
}

func (a *mqlAwsS3control) multiRegionAccessPoints() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	accountID := conn.AccountId()
	res := []any{}
	paginator := s3control.NewListMultiRegionAccessPointsPaginator(conn.S3Control(multiRegionAccessPointRegion), &s3control.ListMultiRegionAccessPointsInput{
		AccountId: aws.String(accountID),
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			return readError(err, "s3:ListMultiRegionAccessPoints", &a.MultiRegionAccessPoints)
		}
		for _, ap := range page.AccessPoints {
			obj, err := CreateResource(a.MqlRuntime, ResourceAwsS3controlMultiRegionAccessPoint, map[string]*llx.RawData{
				"__id":      llx.StringData(ResourceAwsS3control + "/" + accountID + "/multiRegionAccessPoint/" + aws.ToString(ap.Name)),
				"name":      llx.StringDataPtr(ap.Name),
				"alias":     llx.StringDataPtr(ap.Alias),
				"status":    llx.StringData(string(ap.Status)),
				"createdAt": llx.TimeDataPtr(ap.CreatedAt),
			})
			if err != nil {
				return nil, err
			}
			mqlAp := obj.(*mqlAwsS3controlMultiRegionAccessPoint)
			mqlAp.cachePublicAccessBlock = ap.PublicAccessBlock
			mqlAp.cacheBuckets = ownedMultiRegionBuckets(ap.Regions, accountID)
			res = append(res, mqlAp)
		}
	}
	return res, nil
}

func (a *mqlAwsS3controlMultiRegionAccessPoint) blockPublicAccess() (*mqlAwsS3PublicAccessBlock, error) {
	config := a.cachePublicAccessBlock
	if config == nil {
		a.BlockPublicAccess.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlS3PublicAccessBlock(a.MqlRuntime, a.MqlID(),
		config.BlockPublicAcls, config.BlockPublicPolicy, config.IgnorePublicAcls, config.RestrictPublicBuckets)
}

func (a *mqlAwsS3controlMultiRegionAccessPoint) buckets() ([]any, error) {
	res := []any{}
	for _, name := range a.cacheBuckets {
		bucket, err := NewResource(a.MqlRuntime, ResourceAwsS3Bucket, map[string]*llx.RawData{"name": llx.StringData(name)})
		if err != nil {
			return nil, err
		}
		res = append(res, bucket)
	}
	return res, nil
}
