// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/opensearchserverless"
	aosstypes "github.com/aws/aws-sdk-go-v2/service/opensearchserverless/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// aossIngestionIssues turns alerts or failure reasons into dicts with a code
// and a message.
func aossIngestionIssues[T aosstypes.IngestionAlert | aosstypes.IngestionFailureReason](items []T) []any {
	res := make([]any, 0, len(items))
	for _, item := range items {
		var code, message string
		switch v := any(item).(type) {
		case aosstypes.IngestionAlert:
			code, message = string(v.Code), convert.ToValue(v.Message)
		case aosstypes.IngestionFailureReason:
			code, message = string(v.Code), convert.ToValue(v.Message)
		}
		res = append(res, map[string]any{"code": code, "message": message})
	}
	return res
}

// aossS3Counts reads the S3 ingestion counts, each nil when not reported.
func aossS3Counts(stats *aosstypes.IngestionStatistics) (discovered, ingested, failed *int64) {
	if stats == nil || stats.S3 == nil {
		return nil, nil, nil
	}
	return stats.S3.ObjectsDiscovered, stats.S3.ObjectsIngested, stats.S3.ObjectsFailed
}

// aossBucketRef builds the init arguments of an S3 bucket from the name or
// ARN an ingestion source reports, nil when there is none.
func aossBucketRef(bucket string) map[string]*llx.RawData {
	if bucket == "" {
		return nil
	}
	if strings.HasPrefix(bucket, "arn:") {
		return map[string]*llx.RawData{"arn": llx.StringData(bucket)}
	}
	return map[string]*llx.RawData{"name": llx.StringData(bucket)}
}

func resolveAossBucket(runtime *plugin.Runtime, bucket string, field *plugin.TValue[*mqlAwsS3Bucket]) (*mqlAwsS3Bucket, error) {
	args := aossBucketRef(bucket)
	if args == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsS3Bucket, args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsS3Bucket), nil
}

// aossCollectionByID finds a collection in the already-listed collections.
func aossCollectionByID(runtime *plugin.Runtime, region, id string) (*mqlAwsOpensearchserverlessCollection, error) {
	obj, err := CreateResource(runtime, ResourceAwsOpensearchserverless, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	cols := obj.(*mqlAwsOpensearchserverless).GetCollections()
	if cols.Error != nil {
		return nil, cols.Error
	}
	for _, raw := range cols.Data {
		if c, ok := raw.(*mqlAwsOpensearchserverlessCollection); ok && c.Region.Data == region && c.Id.Data == id {
			return c, nil
		}
	}
	return nil, nil
}

// --- ingestion streams ---

func (a *mqlAwsOpensearchserverlessCollection) ingestionStreams() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.OpenSearchServerless(a.Region.Data)
	ctx := context.Background()
	collectionID := a.Id.Data
	res := []any{}
	paginator := opensearchserverless.NewListIngestionStreamsPaginator(svc, &opensearchserverless.ListIngestionStreamsInput{
		CollectionId: &collectionID,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("aoss:ListIngestionStreams"))
			}
			return nil, err
		}
		for _, s := range page.IngestionStreamSummaries {
			out, err := svc.GetIngestionStream(ctx, &opensearchserverless.GetIngestionStreamInput{
				CollectionId:      &collectionID,
				IngestionStreamId: s.IngestionStreamId,
			})
			if err != nil {
				if Is400AccessDeniedError(err) {
					return nil, llx.Forbidden(err, llx.WithPermissions("aoss:GetIngestionStream"))
				}
				return nil, err
			}
			if out.IngestionStreamDetail == nil {
				continue
			}
			mqlStream, err := newMqlAossIngestionStream(a.MqlRuntime, a.Region.Data, *out.IngestionStreamDetail)
			if err != nil {
				return nil, err
			}
			mqlStream.cacheCollection = a
			res = append(res, mqlStream)
		}
	}
	return res, nil
}

func newMqlAossIngestionStream(runtime *plugin.Runtime, region string, d aosstypes.IngestionStreamDetail) (*mqlAwsOpensearchserverlessIngestionStream, error) {
	discovered, ingested, failed := aossS3Counts(d.Statistics)
	res, err := CreateResource(runtime, ResourceAwsOpensearchserverlessIngestionStream, map[string]*llx.RawData{
		"__id":              llx.StringDataPtr(d.Arn),
		"arn":               llx.StringDataPtr(d.Arn),
		"id":                llx.StringDataPtr(d.IngestionStreamId),
		"name":              llx.StringDataPtr(d.IngestionStreamName),
		"region":            llx.StringData(region),
		"status":            llx.StringDataPtr(nonEmptyEnum(d.Status)),
		"state":             llx.StringDataPtr(nonEmptyEnum(d.State)),
		"indexName":         llx.StringDataPtr(d.IndexName),
		"failureIndexName":  llx.StringData(convert.ToValue(d.FailureIndexName)),
		"revision":          llx.IntDataPtr(d.Revision),
		"createdAt":         llx.TimeDataPtr(d.CreatedAt),
		"updatedAt":         llx.TimeDataPtr(d.UpdatedAt),
		"activeAlerts":      llx.ArrayData(aossIngestionIssues(d.ActiveAlerts), types.Dict),
		"failureReasons":    llx.ArrayData(aossIngestionIssues(d.FailureReasons), types.Dict),
		"objectsDiscovered": llx.IntDataPtr(discovered),
		"objectsIngested":   llx.IntDataPtr(ingested),
		"objectsFailed":     llx.IntDataPtr(failed),
	})
	if err != nil {
		return nil, err
	}
	s := res.(*mqlAwsOpensearchserverlessIngestionStream)
	s.cacheRoleArn = convert.ToValue(d.RoleArn)
	s.cacheCollectionID = convert.ToValue(d.CollectionId)
	if d.Source != nil && d.Source.S3 != nil {
		s.cacheSqsArn = convert.ToValue(d.Source.S3.SqsArn)
		s.cacheBuckets = d.Source.S3.Buckets
	}
	return s, nil
}

type mqlAwsOpensearchserverlessIngestionStreamInternal struct {
	cacheCollection   *mqlAwsOpensearchserverlessCollection
	cacheCollectionID string
	cacheRoleArn      string
	cacheSqsArn       string
	cacheBuckets      []aosstypes.StreamBucketConfig
}

func (a *mqlAwsOpensearchserverlessIngestionStream) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsOpensearchserverlessIngestionStream) collection() (*mqlAwsOpensearchserverlessCollection, error) {
	if a.cacheCollection != nil {
		return a.cacheCollection, nil
	}
	c, err := aossCollectionByID(a.MqlRuntime, a.Region.Data, a.cacheCollectionID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		a.Collection.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return c, nil
}

func (a *mqlAwsOpensearchserverlessIngestionStream) iamRole() (*mqlAwsIamRole, error) {
	if a.cacheRoleArn == "" {
		a.IamRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsIamRole, map[string]*llx.RawData{"arn": llx.StringData(a.cacheRoleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsOpensearchserverlessIngestionStream) sqsQueue() (*mqlAwsSqsQueue, error) {
	if a.cacheSqsArn == "" {
		a.SqsQueue.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if _, err := arn.Parse(a.cacheSqsArn); err != nil {
		return nil, fmt.Errorf("ingestion stream %s reports an invalid queue ARN %q: %w", a.Arn.Data, a.cacheSqsArn, err)
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsSqsQueue, map[string]*llx.RawData{"arn": llx.StringData(a.cacheSqsArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSqsQueue), nil
}

func (a *mqlAwsOpensearchserverlessIngestionStream) sourceBuckets() ([]any, error) {
	res := []any{}
	for i, b := range a.cacheBuckets {
		bucket := convert.ToValue(b.Bucket)
		mqlBucket, err := CreateResource(a.MqlRuntime, ResourceAwsOpensearchserverlessIngestionStreamSourceBucket, map[string]*llx.RawData{
			"__id":                 llx.StringData(fmt.Sprintf("%s/sourceBucket/%d/%s", a.Arn.Data, i, bucket)),
			"bucketOwnerAccountId": llx.StringData(convert.ToValue(b.BucketOwnerAccountId)),
			"initialScan":          llx.StringData(string(b.InitialScan)),
		})
		if err != nil {
			return nil, err
		}
		sb := mqlBucket.(*mqlAwsOpensearchserverlessIngestionStreamSourceBucket)
		sb.cacheBucket = bucket
		res = append(res, sb)
	}
	return res, nil
}

type mqlAwsOpensearchserverlessIngestionStreamSourceBucketInternal struct {
	cacheBucket string
}

func (a *mqlAwsOpensearchserverlessIngestionStreamSourceBucket) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsOpensearchserverlessIngestionStreamSourceBucket) bucket() (*mqlAwsS3Bucket, error) {
	return resolveAossBucket(a.MqlRuntime, a.cacheBucket, &a.Bucket)
}

// --- ingestion jobs ---

func (a *mqlAwsOpensearchserverlessCollection) ingestionJobs() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.OpenSearchServerless(a.Region.Data)
	ctx := context.Background()
	collectionID := a.Id.Data
	res := []any{}
	paginator := opensearchserverless.NewListIngestionJobsPaginator(svc, &opensearchserverless.ListIngestionJobsInput{
		CollectionId: &collectionID,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("aoss:ListIngestionJobs"))
			}
			return nil, err
		}
		for _, j := range page.IngestionJobSummaries {
			out, err := svc.GetIngestionJob(ctx, &opensearchserverless.GetIngestionJobInput{
				CollectionId:   &collectionID,
				IngestionJobId: j.IngestionJobId,
			})
			if err != nil {
				if Is400AccessDeniedError(err) {
					return nil, llx.Forbidden(err, llx.WithPermissions("aoss:GetIngestionJob"))
				}
				return nil, err
			}
			if out.IngestionJobDetail == nil {
				continue
			}
			mqlJob, err := newMqlAossIngestionJob(a.MqlRuntime, a.Region.Data, *out.IngestionJobDetail)
			if err != nil {
				return nil, err
			}
			mqlJob.cacheCollection = a
			res = append(res, mqlJob)
		}
	}
	return res, nil
}

func newMqlAossIngestionJob(runtime *plugin.Runtime, region string, d aosstypes.IngestionJobDetail) (*mqlAwsOpensearchserverlessIngestionJob, error) {
	discovered, ingested, failed := aossS3Counts(d.Statistics)
	var bucket, owner, prefix string
	if d.Source != nil && d.Source.S3 != nil {
		bucket = convert.ToValue(d.Source.S3.Bucket)
		owner = convert.ToValue(d.Source.S3.BucketOwnerAccountId)
		prefix = convert.ToValue(d.Source.S3.KeyPrefix)
	}
	res, err := CreateResource(runtime, ResourceAwsOpensearchserverlessIngestionJob, map[string]*llx.RawData{
		"__id":                       llx.StringDataPtr(d.Arn),
		"arn":                        llx.StringDataPtr(d.Arn),
		"id":                         llx.StringDataPtr(d.IngestionJobId),
		"name":                       llx.StringDataPtr(d.IngestionJobName),
		"region":                     llx.StringData(region),
		"status":                     llx.StringDataPtr(nonEmptyEnum(d.Status)),
		"state":                      llx.StringDataPtr(nonEmptyEnum(d.State)),
		"indexName":                  llx.StringDataPtr(d.IndexName),
		"failureIndexName":           llx.StringData(convert.ToValue(d.FailureIndexName)),
		"revision":                   llx.IntDataPtr(d.Revision),
		"createdAt":                  llx.TimeDataPtr(d.CreatedAt),
		"updatedAt":                  llx.TimeDataPtr(d.UpdatedAt),
		"sourceBucketOwnerAccountId": llx.StringData(owner),
		"sourceKeyPrefix":            llx.StringData(prefix),
		"activeAlerts":               llx.ArrayData(aossIngestionIssues(d.ActiveAlerts), types.Dict),
		"failureReasons":             llx.ArrayData(aossIngestionIssues(d.FailureReasons), types.Dict),
		"objectsDiscovered":          llx.IntDataPtr(discovered),
		"objectsIngested":            llx.IntDataPtr(ingested),
		"objectsFailed":              llx.IntDataPtr(failed),
	})
	if err != nil {
		return nil, err
	}
	j := res.(*mqlAwsOpensearchserverlessIngestionJob)
	j.cacheBucket = bucket
	j.cacheCollectionID = convert.ToValue(d.CollectionId)
	return j, nil
}

type mqlAwsOpensearchserverlessIngestionJobInternal struct {
	cacheCollection   *mqlAwsOpensearchserverlessCollection
	cacheCollectionID string
	cacheBucket       string
}

func (a *mqlAwsOpensearchserverlessIngestionJob) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsOpensearchserverlessIngestionJob) collection() (*mqlAwsOpensearchserverlessCollection, error) {
	if a.cacheCollection != nil {
		return a.cacheCollection, nil
	}
	c, err := aossCollectionByID(a.MqlRuntime, a.Region.Data, a.cacheCollectionID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		a.Collection.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return c, nil
}

func (a *mqlAwsOpensearchserverlessIngestionJob) sourceBucket() (*mqlAwsS3Bucket, error) {
	return resolveAossBucket(a.MqlRuntime, a.cacheBucket, &a.SourceBucket)
}
