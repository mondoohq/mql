// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/opensearch"
	opensearch_types "github.com/aws/aws-sdk-go-v2/service/opensearch/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// opensearchIngestionIssues turns ingestion failure reasons into dicts with a
// code and a message.
func opensearchIngestionIssues(items []opensearch_types.IngestionIssue) []any {
	res := make([]any, 0, len(items))
	for _, item := range items {
		res = append(res, map[string]any{
			"code":    string(item.Code),
			"message": convert.ToValue(item.Message),
		})
	}
	return res
}

// opensearchStreamSourceBuckets returns the names or ARNs of the buckets an
// ingestion stream reads from, skipping entries without one.
func opensearchStreamSourceBuckets(src *opensearch_types.IngestionStreamSource) []string {
	if src == nil || src.S3 == nil {
		return nil
	}
	res := make([]string, 0, len(src.S3.Buckets))
	for _, b := range src.S3.Buckets {
		if name := convert.ToValue(b.Bucket); name != "" {
			res = append(res, name)
		}
	}
	return res
}

// --- ingestion streams ---

func (a *mqlAwsOpensearchDomain) ingestionStreams() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.OpenSearch(a.Region.Data)
	ctx := context.Background()
	domainName := a.Name.Data
	res := []any{}
	paginator := opensearch.NewListIngestionStreamsPaginator(svc, &opensearch.ListIngestionStreamsInput{
		DomainName: &domainName,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("es:ListIngestionStreams"))
			}
			return nil, err
		}
		for _, s := range page.IngestionStreamSummaries {
			out, err := svc.GetIngestionStream(ctx, &opensearch.GetIngestionStreamInput{
				DomainName:        &domainName,
				IngestionStreamId: s.IngestionStreamId,
			})
			if err != nil {
				if Is400AccessDeniedError(err) {
					return nil, llx.Forbidden(err, llx.WithPermissions("es:GetIngestionStream"))
				}
				return nil, err
			}
			if out.IngestionStreamDetail == nil {
				continue
			}
			mqlStream, err := newMqlOpensearchIngestionStream(a.MqlRuntime, a.Region.Data, *out.IngestionStreamDetail)
			if err != nil {
				return nil, err
			}
			mqlStream.cacheDomain = a
			res = append(res, mqlStream)
		}
	}
	return res, nil
}

func newMqlOpensearchIngestionStream(runtime *plugin.Runtime, region string, d opensearch_types.IngestionStreamDetail) (*mqlAwsOpensearchDomainIngestionStream, error) {
	res, err := CreateResource(runtime, ResourceAwsOpensearchDomainIngestionStream, map[string]*llx.RawData{
		"__id":             llx.StringDataPtr(d.Arn),
		"arn":              llx.StringDataPtr(d.Arn),
		"id":               llx.StringDataPtr(d.IngestionStreamId),
		"name":             llx.StringDataPtr(d.IngestionStreamName),
		"region":           llx.StringData(region),
		"status":           llx.StringDataPtr(nonEmptyEnum(d.Status)),
		"state":            llx.StringDataPtr(nonEmptyEnum(d.State)),
		"indexName":        llx.StringDataPtr(d.IndexName),
		"failureIndexName": llx.StringDataPtr(d.FailureIndexName),
		"createdAt":        llx.TimeDataPtr(d.CreatedAt),
		"updatedAt":        llx.TimeDataPtr(d.UpdatedAt),
		"failureReasons":   llx.ArrayData(opensearchIngestionIssues(d.FailureReasons), types.Dict),
	})
	if err != nil {
		return nil, err
	}
	s := res.(*mqlAwsOpensearchDomainIngestionStream)
	s.cacheDomainArn = convert.ToValue(d.DomainArn)
	s.cacheRoleArn = convert.ToValue(d.RoleArn)
	if d.Source != nil && d.Source.S3 != nil {
		s.cacheSqsArn = convert.ToValue(d.Source.S3.SqsArn)
	}
	s.cacheBuckets = opensearchStreamSourceBuckets(d.Source)
	return s, nil
}

type mqlAwsOpensearchDomainIngestionStreamInternal struct {
	cacheDomain    *mqlAwsOpensearchDomain
	cacheDomainArn string
	cacheRoleArn   string
	cacheSqsArn    string
	cacheBuckets   []string
}

func (a *mqlAwsOpensearchDomainIngestionStream) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsOpensearchDomainIngestionStream) domain() (*mqlAwsOpensearchDomain, error) {
	return resolveOpensearchIngestionDomain(a.MqlRuntime, a.cacheDomain, a.cacheDomainArn, &a.Domain)
}

func (a *mqlAwsOpensearchDomainIngestionStream) iamRole() (*mqlAwsIamRole, error) {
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

func (a *mqlAwsOpensearchDomainIngestionStream) sqsQueue() (*mqlAwsSqsQueue, error) {
	if a.cacheSqsArn == "" {
		a.SqsQueue.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if _, err := arn.Parse(a.cacheSqsArn); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("ingestion stream %s reports an invalid queue ARN %q: %w", a.Arn.Data, a.cacheSqsArn, err))
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsSqsQueue, map[string]*llx.RawData{"arn": llx.StringData(a.cacheSqsArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSqsQueue), nil
}

func (a *mqlAwsOpensearchDomainIngestionStream) sourceBuckets() ([]any, error) {
	res := make([]any, 0, len(a.cacheBuckets))
	for _, bucket := range a.cacheBuckets {
		mqlBucket, err := NewResource(a.MqlRuntime, ResourceAwsS3Bucket, aossBucketRef(bucket))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlBucket)
	}
	return res, nil
}

// --- ingestion jobs ---

func (a *mqlAwsOpensearchDomain) ingestionJobs() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.OpenSearch(a.Region.Data)
	ctx := context.Background()
	domainName := a.Name.Data
	res := []any{}
	paginator := opensearch.NewListIngestionJobsPaginator(svc, &opensearch.ListIngestionJobsInput{
		DomainName: &domainName,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("es:ListIngestionJobs"))
			}
			return nil, err
		}
		for _, j := range page.IngestionJobSummaries {
			out, err := svc.GetIngestionJob(ctx, &opensearch.GetIngestionJobInput{
				DomainName:     &domainName,
				IngestionJobId: j.IngestionJobId,
			})
			if err != nil {
				if Is400AccessDeniedError(err) {
					return nil, llx.Forbidden(err, llx.WithPermissions("es:GetIngestionJob"))
				}
				return nil, err
			}
			if out.IngestionJobDetail == nil {
				continue
			}
			mqlJob, err := newMqlOpensearchIngestionJob(a.MqlRuntime, a.Region.Data, *out.IngestionJobDetail)
			if err != nil {
				return nil, err
			}
			mqlJob.cacheDomain = a
			res = append(res, mqlJob)
		}
	}
	return res, nil
}

// opensearchJobSource returns the bucket and key prefix an ingestion job reads
// from, each empty when not reported.
func opensearchJobSource(src *opensearch_types.IngestionJobSource) (bucket, prefix string) {
	if src == nil || src.S3 == nil {
		return "", ""
	}
	return convert.ToValue(src.S3.Bucket), convert.ToValue(src.S3.KeyPrefix)
}

func newMqlOpensearchIngestionJob(runtime *plugin.Runtime, region string, d opensearch_types.IngestionJobDetail) (*mqlAwsOpensearchDomainIngestionJob, error) {
	bucket, prefix := opensearchJobSource(d.Source)
	res, err := CreateResource(runtime, ResourceAwsOpensearchDomainIngestionJob, map[string]*llx.RawData{
		"__id":             llx.StringDataPtr(d.Arn),
		"arn":              llx.StringDataPtr(d.Arn),
		"id":               llx.StringDataPtr(d.IngestionJobId),
		"name":             llx.StringDataPtr(d.IngestionJobName),
		"region":           llx.StringData(region),
		"status":           llx.StringDataPtr(nonEmptyEnum(d.Status)),
		"state":            llx.StringDataPtr(nonEmptyEnum(d.State)),
		"indexName":        llx.StringDataPtr(d.IndexName),
		"failureIndexName": llx.StringDataPtr(d.FailureIndexName),
		"createdAt":        llx.TimeDataPtr(d.CreatedAt),
		"updatedAt":        llx.TimeDataPtr(d.UpdatedAt),
		"sourceKeyPrefix":  llx.StringData(prefix),
		"failureReasons":   llx.ArrayData(opensearchIngestionIssues(d.FailureReasons), types.Dict),
	})
	if err != nil {
		return nil, err
	}
	j := res.(*mqlAwsOpensearchDomainIngestionJob)
	j.cacheDomainArn = convert.ToValue(d.DomainArn)
	j.cacheBucket = bucket
	return j, nil
}

type mqlAwsOpensearchDomainIngestionJobInternal struct {
	cacheDomain    *mqlAwsOpensearchDomain
	cacheDomainArn string
	cacheBucket    string
}

func (a *mqlAwsOpensearchDomainIngestionJob) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsOpensearchDomainIngestionJob) domain() (*mqlAwsOpensearchDomain, error) {
	return resolveOpensearchIngestionDomain(a.MqlRuntime, a.cacheDomain, a.cacheDomainArn, &a.Domain)
}

func (a *mqlAwsOpensearchDomainIngestionJob) sourceBucket() (*mqlAwsS3Bucket, error) {
	return resolveAossBucket(a.MqlRuntime, a.cacheBucket, &a.SourceBucket)
}

// resolveOpensearchIngestionDomain returns the domain an ingestion stream or
// job belongs to: the listing domain when known, otherwise the domain named by
// the reported ARN.
func resolveOpensearchIngestionDomain(runtime *plugin.Runtime, cached *mqlAwsOpensearchDomain, domainArn string, field *plugin.TValue[*mqlAwsOpensearchDomain]) (*mqlAwsOpensearchDomain, error) {
	if cached != nil {
		return cached, nil
	}
	if domainArn == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsOpensearchDomain, map[string]*llx.RawData{"arn": llx.StringData(domainArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsOpensearchDomain), nil
}
