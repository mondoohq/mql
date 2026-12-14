// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/service/transcribe"
	transcribetypes "github.com/aws/aws-sdk-go-v2/service/transcribe/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsTranscribe) id() (string, error) {
	return "aws.transcribe", nil
}

// transcribeArn builds the ARN of a Transcribe resource. The list APIs return
// names only, and the ARN layout is documented per resource type, for example
// arn:aws:transcribe:us-east-1:123456789012:vocabulary/my-vocabulary.
func transcribeArn(region, accountID, resourceType, name string) string {
	return fmt.Sprintf("arn:%s:transcribe:%s:%s:%s/%s", kmsPartitionForRegion(region), region, accountID, resourceType, name)
}

// transcribeTags reads the tags of a Transcribe resource.
func transcribeTags(runtime *plugin.Runtime, region, resourceArn string) (map[string]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.Transcribe(region).ListTagsForResource(context.Background(), &transcribe.ListTagsForResourceInput{
		ResourceArn: &resourceArn,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("transcribe:ListTagsForResource"))
		}
		return nil, err
	}
	return transcribeTagMap(out.Tags), nil
}

func transcribeTagMap(tags []transcribetypes.Tag) map[string]any {
	res := make(map[string]any, len(tags))
	for _, t := range tags {
		if t.Key == nil {
			continue
		}
		res[*t.Key] = convert.ToValue(t.Value)
	}
	return res
}

// transcribeEncryption splits an encryption configuration into the key
// reference and its encryption context.
func transcribeEncryption(cfg *transcribetypes.EncryptionConfiguration) (*string, map[string]any) {
	if cfg == nil {
		return nil, map[string]any{}
	}
	return cfg.KMSKey, toInterfaceMap(cfg.KMSEncryptionContext)
}

func transcribeRole(runtime *plugin.Runtime, roleArn string, field *plugin.TValue[*mqlAwsIamRole]) (*mqlAwsIamRole, error) {
	if roleArn == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsIamRole, map[string]*llx.RawData{
		"arn": llx.StringData(roleArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

// ---------------------------------------------------------------------------
// vocabularies

func (a *mqlAwsTranscribe) vocabularies() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "transcribe", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Transcribe(region)
		res := []any{}
		paginator := transcribe.NewListVocabulariesPaginator(svc, &transcribe.ListVocabulariesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, v := range page.Vocabularies {
				name := convert.ToValue(v.VocabularyName)
				vocabArn := transcribeArn(region, conn.AccountId(), "vocabulary", name)
				mqlVocab, err := CreateResource(a.MqlRuntime, ResourceAwsTranscribeVocabulary, map[string]*llx.RawData{
					"__id":         llx.StringData(vocabArn),
					"arn":          llx.StringData(vocabArn),
					"name":         llx.StringData(name),
					"region":       llx.StringData(region),
					"languageCode": llx.StringDataPtr(nonEmptyEnum(v.LanguageCode)),
					"state":        llx.StringDataPtr(nonEmptyEnum(v.VocabularyState)),
					"updatedAt":    llx.TimeDataPtr(v.LastModifiedTime),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlVocab)
			}
		}
		return res, nil
	})
}

type mqlAwsTranscribeVocabularyInternal struct {
	fetched atomic.Bool
	detail  *transcribe.GetVocabularyOutput
	lock    sync.Mutex
}

func (a *mqlAwsTranscribeVocabulary) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsTranscribeVocabulary) fetchDetail() (*transcribe.GetVocabularyOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	name := a.Name.Data
	out, err := conn.Transcribe(a.Region.Data).GetVocabulary(context.Background(), &transcribe.GetVocabularyInput{
		VocabularyName: &name,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("transcribe:GetVocabulary"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return out, nil
}

func (a *mqlAwsTranscribeVocabulary) failureReason() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.FailureReason == nil {
		a.FailureReason.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.FailureReason, nil
}

func (a *mqlAwsTranscribeVocabulary) kmsKey() (*mqlAwsKmsKey, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	key, _ := transcribeEncryption(d.EncryptionConfiguration)
	return resolveKmsKeyRef(a.MqlRuntime, key, a.Region.Data, &a.KmsKey.State)
}

func (a *mqlAwsTranscribeVocabulary) kmsEncryptionContext() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	_, ctx := transcribeEncryption(d.EncryptionConfiguration)
	return ctx, nil
}

func (a *mqlAwsTranscribeVocabulary) iamRole() (*mqlAwsIamRole, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return transcribeRole(a.MqlRuntime, convert.ToValue(d.DataAccessRoleArn), &a.IamRole)
}

func (a *mqlAwsTranscribeVocabulary) tags() (map[string]any, error) {
	return transcribeTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// ---------------------------------------------------------------------------
// medical vocabularies

func (a *mqlAwsTranscribe) medicalVocabularies() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "transcribe", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Transcribe(region)
		res := []any{}
		paginator := transcribe.NewListMedicalVocabulariesPaginator(svc, &transcribe.ListMedicalVocabulariesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, v := range page.Vocabularies {
				name := convert.ToValue(v.VocabularyName)
				vocabArn := transcribeArn(region, conn.AccountId(), "medical-vocabulary", name)
				mqlVocab, err := CreateResource(a.MqlRuntime, ResourceAwsTranscribeMedicalVocabulary, map[string]*llx.RawData{
					"__id":         llx.StringData(vocabArn),
					"arn":          llx.StringData(vocabArn),
					"name":         llx.StringData(name),
					"region":       llx.StringData(region),
					"languageCode": llx.StringDataPtr(nonEmptyEnum(v.LanguageCode)),
					"state":        llx.StringDataPtr(nonEmptyEnum(v.VocabularyState)),
					"updatedAt":    llx.TimeDataPtr(v.LastModifiedTime),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlVocab)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsTranscribeMedicalVocabulary) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsTranscribeMedicalVocabulary) failureReason() (string, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	name := a.Name.Data
	out, err := conn.Transcribe(a.Region.Data).GetMedicalVocabulary(context.Background(), &transcribe.GetMedicalVocabularyInput{
		VocabularyName: &name,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return "", llx.Forbidden(err, llx.WithPermissions("transcribe:GetMedicalVocabulary"))
		}
		return "", err
	}
	if out.FailureReason == nil {
		a.FailureReason.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *out.FailureReason, nil
}

func (a *mqlAwsTranscribeMedicalVocabulary) tags() (map[string]any, error) {
	return transcribeTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// ---------------------------------------------------------------------------
// vocabulary filters

func (a *mqlAwsTranscribe) vocabularyFilters() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "transcribe", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Transcribe(region)
		res := []any{}
		paginator := transcribe.NewListVocabularyFiltersPaginator(svc, &transcribe.ListVocabularyFiltersInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, f := range page.VocabularyFilters {
				name := convert.ToValue(f.VocabularyFilterName)
				filterArn := transcribeArn(region, conn.AccountId(), "vocabulary-filter", name)
				mqlFilter, err := CreateResource(a.MqlRuntime, ResourceAwsTranscribeVocabularyFilter, map[string]*llx.RawData{
					"__id":         llx.StringData(filterArn),
					"arn":          llx.StringData(filterArn),
					"name":         llx.StringData(name),
					"region":       llx.StringData(region),
					"languageCode": llx.StringDataPtr(nonEmptyEnum(f.LanguageCode)),
					"updatedAt":    llx.TimeDataPtr(f.LastModifiedTime),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlFilter)
			}
		}
		return res, nil
	})
}

type mqlAwsTranscribeVocabularyFilterInternal struct {
	fetched atomic.Bool
	detail  *transcribe.GetVocabularyFilterOutput
	lock    sync.Mutex
}

func (a *mqlAwsTranscribeVocabularyFilter) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsTranscribeVocabularyFilter) fetchDetail() (*transcribe.GetVocabularyFilterOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	name := a.Name.Data
	out, err := conn.Transcribe(a.Region.Data).GetVocabularyFilter(context.Background(), &transcribe.GetVocabularyFilterInput{
		VocabularyFilterName: &name,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("transcribe:GetVocabularyFilter"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return out, nil
}

func (a *mqlAwsTranscribeVocabularyFilter) kmsKey() (*mqlAwsKmsKey, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	key, _ := transcribeEncryption(d.EncryptionConfiguration)
	return resolveKmsKeyRef(a.MqlRuntime, key, a.Region.Data, &a.KmsKey.State)
}

func (a *mqlAwsTranscribeVocabularyFilter) kmsEncryptionContext() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	_, ctx := transcribeEncryption(d.EncryptionConfiguration)
	return ctx, nil
}

func (a *mqlAwsTranscribeVocabularyFilter) iamRole() (*mqlAwsIamRole, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return transcribeRole(a.MqlRuntime, convert.ToValue(d.DataAccessRoleArn), &a.IamRole)
}

func (a *mqlAwsTranscribeVocabularyFilter) tags() (map[string]any, error) {
	return transcribeTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// ---------------------------------------------------------------------------
// language models

type mqlAwsTranscribeLanguageModelInternal struct {
	cacheKmsKey  *string
	cacheRoleArn string
}

func (a *mqlAwsTranscribe) languageModels() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "transcribe/languageModels", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Transcribe(region)
		res := []any{}
		paginator := transcribe.NewListLanguageModelsPaginator(svc, &transcribe.ListLanguageModelsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, m := range page.Models {
				mqlModel, err := newMqlTranscribeLanguageModel(a.MqlRuntime, conn.AccountId(), region, m)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlModel)
			}
		}
		return res, nil
	})
}

func newMqlTranscribeLanguageModel(runtime *plugin.Runtime, accountID, region string, m transcribetypes.LanguageModel) (*mqlAwsTranscribeLanguageModel, error) {
	name := convert.ToValue(m.ModelName)
	modelArn := transcribeArn(region, accountID, "language-model", name)
	key, encCtx := transcribeEncryption(m.EncryptionConfiguration)

	trainingUri, tuningUri, roleArn := llx.NilData, llx.NilData, ""
	if in := m.InputDataConfig; in != nil {
		trainingUri = llx.StringDataPtr(in.S3Uri)
		tuningUri = llx.StringDataPtr(in.TuningDataS3Uri)
		roleArn = convert.ToValue(in.DataAccessRoleArn)
	}

	res, err := CreateResource(runtime, ResourceAwsTranscribeLanguageModel, map[string]*llx.RawData{
		"__id":                 llx.StringData(modelArn),
		"arn":                  llx.StringData(modelArn),
		"name":                 llx.StringData(name),
		"region":               llx.StringData(region),
		"languageCode":         llx.StringDataPtr(nonEmptyEnum(m.LanguageCode)),
		"baseModelName":        llx.StringDataPtr(nonEmptyEnum(m.BaseModelName)),
		"status":               llx.StringDataPtr(nonEmptyEnum(m.ModelStatus)),
		"failureReason":        llx.StringDataPtr(m.FailureReason),
		"upgradeAvailable":     llx.BoolDataPtr(m.UpgradeAvailability),
		"createdAt":            llx.TimeDataPtr(m.CreateTime),
		"updatedAt":            llx.TimeDataPtr(m.LastModifiedTime),
		"trainingDataS3Uri":    trainingUri,
		"tuningDataS3Uri":      tuningUri,
		"kmsEncryptionContext": llx.MapData(encCtx, types.String),
	})
	if err != nil {
		return nil, err
	}
	mqlModel := res.(*mqlAwsTranscribeLanguageModel)
	mqlModel.cacheKmsKey = key
	mqlModel.cacheRoleArn = roleArn
	return mqlModel, nil
}

func (a *mqlAwsTranscribeLanguageModel) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsTranscribeLanguageModel) trainingDataBucket() (*mqlAwsS3Bucket, error) {
	return s3BucketRefFromUri(a.MqlRuntime, a.TrainingDataS3Uri.Data, &a.TrainingDataBucket)
}

func (a *mqlAwsTranscribeLanguageModel) tuningDataBucket() (*mqlAwsS3Bucket, error) {
	return s3BucketRefFromUri(a.MqlRuntime, a.TuningDataS3Uri.Data, &a.TuningDataBucket)
}

func (a *mqlAwsTranscribeLanguageModel) iamRole() (*mqlAwsIamRole, error) {
	return transcribeRole(a.MqlRuntime, a.cacheRoleArn, &a.IamRole)
}

func (a *mqlAwsTranscribeLanguageModel) kmsKey() (*mqlAwsKmsKey, error) {
	return resolveKmsKeyRef(a.MqlRuntime, a.cacheKmsKey, a.Region.Data, &a.KmsKey.State)
}

func (a *mqlAwsTranscribeLanguageModel) tags() (map[string]any, error) {
	return transcribeTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// ---------------------------------------------------------------------------
// Call Analytics categories

func (a *mqlAwsTranscribe) callAnalyticsCategories() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "transcribe", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Transcribe(region)
		res := []any{}
		paginator := transcribe.NewListCallAnalyticsCategoriesPaginator(svc, &transcribe.ListCallAnalyticsCategoriesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, c := range page.Categories {
				name := convert.ToValue(c.CategoryName)
				categoryArn := transcribeArn(region, conn.AccountId(), "call-analytics-category", name)
				rules, err := newMqlTranscribeCategoryRules(a.MqlRuntime, categoryArn, c.Rules)
				if err != nil {
					return nil, err
				}
				mqlCategory, err := CreateResource(a.MqlRuntime, ResourceAwsTranscribeCallAnalyticsCategory, map[string]*llx.RawData{
					"__id":      llx.StringData(categoryArn),
					"arn":       llx.StringData(categoryArn),
					"name":      llx.StringData(name),
					"region":    llx.StringData(region),
					"inputType": llx.StringDataPtr(nonEmptyEnum(c.InputType)),
					"createdAt": llx.TimeDataPtr(c.CreateTime),
					"updatedAt": llx.TimeDataPtr(c.LastUpdateTime),
					"rules":     llx.ArrayData(rules, types.Resource(ResourceAwsTranscribeCallAnalyticsCategoryRule)),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlCategory)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsTranscribeCallAnalyticsCategory) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsTranscribeCallAnalyticsCategory) tags() (map[string]any, error) {
	return transcribeTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// transcribeRule is one Call Analytics category rule, flattened across the
// four filter types. A setting the filter type does not have stays nil.
type transcribeRule struct {
	ruleType             string
	negate               bool
	participantRole      *string
	thresholdMs          *int64
	sentiments           []string
	targets              []string
	transcriptFilterType *string
	absoluteTimeRange    map[string]any
	relativeTimeRange    map[string]any
}

// transcribeCategoryRules decodes the rules of a Call Analytics category. A
// filter type this SDK does not know is kept with type "unknown".
func transcribeCategoryRules(rules []transcribetypes.Rule) []transcribeRule {
	res := make([]transcribeRule, 0, len(rules))
	for _, rule := range rules {
		var r transcribeRule
		switch v := rule.(type) {
		case *transcribetypes.RuleMemberInterruptionFilter:
			r.ruleType = "interruptionFilter"
			r.negate = transcribeNegate(v.Value.Negate)
			r.participantRole = nonEmptyEnum(v.Value.ParticipantRole)
			r.thresholdMs = v.Value.Threshold
			r.absoluteTimeRange, r.relativeTimeRange = transcribeTimeRanges(v.Value.AbsoluteTimeRange, v.Value.RelativeTimeRange)
		case *transcribetypes.RuleMemberNonTalkTimeFilter:
			r.ruleType = "nonTalkTimeFilter"
			r.negate = transcribeNegate(v.Value.Negate)
			r.thresholdMs = v.Value.Threshold
			r.absoluteTimeRange, r.relativeTimeRange = transcribeTimeRanges(v.Value.AbsoluteTimeRange, v.Value.RelativeTimeRange)
		case *transcribetypes.RuleMemberSentimentFilter:
			r.ruleType = "sentimentFilter"
			r.negate = transcribeNegate(v.Value.Negate)
			r.participantRole = nonEmptyEnum(v.Value.ParticipantRole)
			r.sentiments = make([]string, 0, len(v.Value.Sentiments))
			for _, s := range v.Value.Sentiments {
				r.sentiments = append(r.sentiments, string(s))
			}
			r.absoluteTimeRange, r.relativeTimeRange = transcribeTimeRanges(v.Value.AbsoluteTimeRange, v.Value.RelativeTimeRange)
		case *transcribetypes.RuleMemberTranscriptFilter:
			r.ruleType = "transcriptFilter"
			r.negate = transcribeNegate(v.Value.Negate)
			r.participantRole = nonEmptyEnum(v.Value.ParticipantRole)
			r.transcriptFilterType = nonEmptyEnum(v.Value.TranscriptFilterType)
			r.targets = append([]string{}, v.Value.Targets...)
			r.absoluteTimeRange, r.relativeTimeRange = transcribeTimeRanges(v.Value.AbsoluteTimeRange, v.Value.RelativeTimeRange)
		default:
			r.ruleType = "unknown"
		}
		res = append(res, r)
	}
	return res
}

// transcribeNegate reads a rule's Negate flag. The API treats an unset flag
// as false: its documented example rule without Negate matches calls that
// meet the filter.
func transcribeNegate(v *bool) bool {
	return v != nil && *v
}

// transcribeTimeRanges renders the optional time ranges of a rule. An absent
// range is nil, which reads as null.
func transcribeTimeRanges(abs *transcribetypes.AbsoluteTimeRange, rel *transcribetypes.RelativeTimeRange) (map[string]any, map[string]any) {
	var absMap, relMap map[string]any
	if abs != nil {
		absMap = map[string]any{}
		transcribeSetInt64(absMap, "startTime", abs.StartTime)
		transcribeSetInt64(absMap, "endTime", abs.EndTime)
		transcribeSetInt64(absMap, "first", abs.First)
		transcribeSetInt64(absMap, "last", abs.Last)
	}
	if rel != nil {
		relMap = map[string]any{}
		transcribeSetInt32(relMap, "startPercentage", rel.StartPercentage)
		transcribeSetInt32(relMap, "endPercentage", rel.EndPercentage)
		transcribeSetInt32(relMap, "first", rel.First)
		transcribeSetInt32(relMap, "last", rel.Last)
	}
	return absMap, relMap
}

func transcribeSetInt64(entry map[string]any, key string, v *int64) {
	if v != nil {
		entry[key] = *v
	}
}

func transcribeSetInt32(entry map[string]any, key string, v *int32) {
	if v != nil {
		entry[key] = int64(*v)
	}
}

// transcribeOptStrings is a string list that reads null when nil.
func transcribeOptStrings(v []string) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	return llx.ArrayData(convert.SliceAnyToInterface(v), types.String)
}

// transcribeOptDict is a dict that reads null when nil.
func transcribeOptDict(v map[string]any) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	return llx.DictData(v)
}

func newMqlTranscribeCategoryRules(runtime *plugin.Runtime, categoryArn string, rules []transcribetypes.Rule) ([]any, error) {
	res := []any{}
	for i, r := range transcribeCategoryRules(rules) {
		mqlRule, err := CreateResource(runtime, ResourceAwsTranscribeCallAnalyticsCategoryRule, map[string]*llx.RawData{
			"__id":                 llx.StringData(fmt.Sprintf("%s/rule/%d", categoryArn, i)),
			"type":                 llx.StringData(r.ruleType),
			"negate":               llx.BoolData(r.negate),
			"participantRole":      llx.StringDataPtr(r.participantRole),
			"thresholdMs":          llx.IntDataPtr(r.thresholdMs),
			"sentiments":           transcribeOptStrings(r.sentiments),
			"targets":              transcribeOptStrings(r.targets),
			"transcriptFilterType": llx.StringDataPtr(r.transcriptFilterType),
			"absoluteTimeRange":    transcribeOptDict(r.absoluteTimeRange),
			"relativeTimeRange":    transcribeOptDict(r.relativeTimeRange),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlRule)
	}
	return res, nil
}
