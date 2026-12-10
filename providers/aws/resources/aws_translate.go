// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/translate"
	translatetypes "github.com/aws/aws-sdk-go-v2/service/translate/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsTranslate) id() (string, error) {
	return "aws.translate", nil
}

// translateEncryptionKey splits an encryption key into its type and the key
// reference, which is null when the resource uses an AWS owned key.
func translateEncryptionKey(key *translatetypes.EncryptionKey) (*string, *string) {
	if key == nil {
		return nil, nil
	}
	return nonEmptyEnum(key.Type), key.Id
}

func translateTags(runtime *plugin.Runtime, region, resourceArn string) (map[string]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.Translate(region).ListTagsForResource(context.Background(), &translate.ListTagsForResourceInput{
		ResourceArn: &resourceArn,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("translate:ListTagsForResource"))
		}
		return nil, err
	}
	res := make(map[string]any, len(out.Tags))
	for _, t := range out.Tags {
		if t.Key != nil {
			res[*t.Key] = convert.ToValue(t.Value)
		}
	}
	return res, nil
}

// ---------------------------------------------------------------------------
// terminologies

type mqlAwsTranslateTerminologyInternal struct {
	cacheKmsKeyId *string
}

func (a *mqlAwsTranslate) terminologies() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "translate", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Translate(region)
		res := []any{}
		paginator := translate.NewListTerminologiesPaginator(svc, &translate.ListTerminologiesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, t := range page.TerminologyPropertiesList {
				if convert.ToValue(t.Arn) == "" {
					continue
				}
				keyType, keyID := translateEncryptionKey(t.EncryptionKey)
				mqlTerm, err := CreateResource(a.MqlRuntime, ResourceAwsTranslateTerminology, map[string]*llx.RawData{
					"__id":                llx.StringDataPtr(t.Arn),
					"arn":                 llx.StringDataPtr(t.Arn),
					"name":                llx.StringDataPtr(t.Name),
					"region":              llx.StringData(region),
					"description":         llx.StringDataPtr(t.Description),
					"sourceLanguageCode":  llx.StringDataPtr(t.SourceLanguageCode),
					"targetLanguageCodes": llx.ArrayData(convert.SliceAnyToInterface(t.TargetLanguageCodes), types.String),
					"directionality":      llx.StringDataPtr(nonEmptyEnum(t.Directionality)),
					"format":              llx.StringDataPtr(nonEmptyEnum(t.Format)),
					"sizeBytes":           llx.IntDataPtr(t.SizeBytes),
					"termCount":           llx.IntDataPtr(t.TermCount),
					"skippedTermCount":    llx.IntDataPtr(t.SkippedTermCount),
					"message":             llx.StringDataPtr(t.Message),
					"encryptionKeyType":   llx.StringDataPtr(keyType),
					"createdAt":           llx.TimeDataPtr(t.CreatedAt),
					"updatedAt":           llx.TimeDataPtr(t.LastUpdatedAt),
				})
				if err != nil {
					return nil, err
				}
				mqlTerm.(*mqlAwsTranslateTerminology).cacheKmsKeyId = keyID
				res = append(res, mqlTerm)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsTranslateTerminology) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsTranslateTerminology) kmsKey() (*mqlAwsKmsKey, error) {
	return resolveKmsKeyRef(a.MqlRuntime, a.cacheKmsKeyId, a.Region.Data, &a.KmsKey.State)
}

func (a *mqlAwsTranslateTerminology) tags() (map[string]any, error) {
	return translateTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// ---------------------------------------------------------------------------
// parallel data

type mqlAwsTranslateParallelDataInternal struct {
	cacheKmsKeyId *string
}

// parallelData is the deprecated name of parallelDataResources.
func (a *mqlAwsTranslate) parallelData() ([]any, error) {
	return a.parallelDataResources()
}

func (a *mqlAwsTranslate) parallelDataResources() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "translate/parallelData", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Translate(region)
		res := []any{}
		paginator := translate.NewListParallelDataPaginator(svc, &translate.ListParallelDataInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, p := range page.ParallelDataPropertiesList {
				if convert.ToValue(p.Arn) == "" {
					continue
				}
				keyType, keyID := translateEncryptionKey(p.EncryptionKey)
				format, s3Uri := llx.NilData, llx.NilData
				if cfg := p.ParallelDataConfig; cfg != nil {
					format = llx.StringDataPtr(nonEmptyEnum(cfg.Format))
					s3Uri = llx.StringDataPtr(cfg.S3Uri)
				}
				mqlData, err := CreateResource(a.MqlRuntime, ResourceAwsTranslateParallelData, map[string]*llx.RawData{
					"__id":                      llx.StringDataPtr(p.Arn),
					"arn":                       llx.StringDataPtr(p.Arn),
					"name":                      llx.StringDataPtr(p.Name),
					"region":                    llx.StringData(region),
					"description":               llx.StringDataPtr(p.Description),
					"status":                    llx.StringDataPtr(nonEmptyEnum(p.Status)),
					"sourceLanguageCode":        llx.StringDataPtr(p.SourceLanguageCode),
					"targetLanguageCodes":       llx.ArrayData(convert.SliceAnyToInterface(p.TargetLanguageCodes), types.String),
					"format":                    format,
					"s3Uri":                     s3Uri,
					"importedDataSize":          llx.IntDataPtr(p.ImportedDataSize),
					"importedRecordCount":       llx.IntDataPtr(p.ImportedRecordCount),
					"failedRecordCount":         llx.IntDataPtr(p.FailedRecordCount),
					"skippedRecordCount":        llx.IntDataPtr(p.SkippedRecordCount),
					"latestUpdateAttemptStatus": llx.StringDataPtr(nonEmptyEnum(p.LatestUpdateAttemptStatus)),
					"latestUpdateAttemptAt":     llx.TimeDataPtr(p.LatestUpdateAttemptAt),
					"message":                   llx.StringDataPtr(p.Message),
					"encryptionKeyType":         llx.StringDataPtr(keyType),
					"createdAt":                 llx.TimeDataPtr(p.CreatedAt),
					"updatedAt":                 llx.TimeDataPtr(p.LastUpdatedAt),
				})
				if err != nil {
					return nil, err
				}
				mqlData.(*mqlAwsTranslateParallelData).cacheKmsKeyId = keyID
				res = append(res, mqlData)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsTranslateParallelData) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsTranslateParallelData) bucket() (*mqlAwsS3Bucket, error) {
	return s3BucketRefFromUri(a.MqlRuntime, a.S3Uri.Data, &a.Bucket)
}

func (a *mqlAwsTranslateParallelData) kmsKey() (*mqlAwsKmsKey, error) {
	return resolveKmsKeyRef(a.MqlRuntime, a.cacheKmsKeyId, a.Region.Data, &a.KmsKey.State)
}

func (a *mqlAwsTranslateParallelData) tags() (map[string]any, error) {
	return translateTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}
