// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/textract"
	textracttypes "github.com/aws/aws-sdk-go-v2/service/textract/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsTextract) id() (string, error) {
	return "aws.textract", nil
}

func textractFeatureTypes(features []textracttypes.FeatureType) []any {
	res := make([]any, 0, len(features))
	for _, f := range features {
		res = append(res, string(f))
	}
	return res
}

func textractTags(runtime *plugin.Runtime, region, resourceArn string) (map[string]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.Textract(region).ListTagsForResource(context.Background(), &textract.ListTagsForResourceInput{
		ResourceARN: &resourceArn,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("textract:ListTagsForResource"))
		}
		return nil, err
	}
	return toInterfaceMap(out.Tags), nil
}

// textractS3Uri renders an S3 object reference as an s3:// URI, or "" when no
// bucket is set.
func textractS3Uri(obj *textracttypes.S3Object) string {
	if obj == nil || obj.Bucket == nil || *obj.Bucket == "" {
		return ""
	}
	return "s3://" + *obj.Bucket + "/" + convert.ToValue(obj.Name)
}

func textractBucketRef(runtime *plugin.Runtime, bucket string, field *plugin.TValue[*mqlAwsS3Bucket]) (*mqlAwsS3Bucket, error) {
	if bucket == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsS3Bucket, map[string]*llx.RawData{
		"name": llx.StringData(bucket),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsS3Bucket), nil
}

// ---------------------------------------------------------------------------
// adapters

func (a *mqlAwsTextract) adapters() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "textract", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Textract(region)
		res := []any{}
		paginator := textract.NewListAdaptersPaginator(svc, &textract.ListAdaptersInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, ad := range page.Adapters {
				id := convert.ToValue(ad.AdapterId)
				if id == "" {
					continue
				}
				mqlAdapter, err := CreateResource(a.MqlRuntime, ResourceAwsTextractAdapter, map[string]*llx.RawData{
					"__id":         llx.StringData(textractAdapterKey(conn.AccountId(), region, id)),
					"id":           llx.StringData(id),
					"name":         llx.StringDataPtr(ad.AdapterName),
					"region":       llx.StringData(region),
					"featureTypes": llx.ArrayData(textractFeatureTypes(ad.FeatureTypes), types.String),
					"createdAt":    llx.TimeDataPtr(ad.CreationTime),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlAdapter)
			}
		}
		return res, nil
	})
}

// textractAdapterKey is the cache id of an adapter. Adapter IDs are only
// unique within an account and region, and the list API returns no ARN.
func textractAdapterKey(accountID, region, adapterID string) string {
	return "aws.textract.adapter/" + accountID + "/" + region + "/" + adapterID
}

type mqlAwsTextractAdapterInternal struct {
	fetched atomic.Bool
	detail  *textract.GetAdapterOutput
	lock    sync.Mutex
}

func (a *mqlAwsTextractAdapter) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsTextractAdapter) fetchDetail() (*textract.GetAdapterOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	id := a.Id.Data
	out, err := conn.Textract(a.Region.Data).GetAdapter(context.Background(), &textract.GetAdapterInput{AdapterId: &id})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("textract:GetAdapter"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return out, nil
}

func (a *mqlAwsTextractAdapter) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.Description == nil {
		a.Description.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.Description, nil
}

func (a *mqlAwsTextractAdapter) autoUpdate() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.AutoUpdate == "" {
		a.AutoUpdate.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(d.AutoUpdate), nil
}

func (a *mqlAwsTextractAdapter) tags() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(d.Tags), nil
}

func (a *mqlAwsTextractAdapter) versions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Textract(a.Region.Data)
	id := a.Id.Data
	res := []any{}
	paginator := textract.NewListAdapterVersionsPaginator(svc, &textract.ListAdapterVersionsInput{AdapterId: &id})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("textract:ListAdapterVersions"))
			}
			return nil, err
		}
		for _, v := range page.AdapterVersions {
			version := convert.ToValue(v.AdapterVersion)
			if version == "" {
				continue
			}
			mqlVersion, err := CreateResource(a.MqlRuntime, ResourceAwsTextractAdapterVersion, map[string]*llx.RawData{
				"__id":          llx.StringData(a.__id + "/version/" + version),
				"version":       llx.StringData(version),
				"status":        llx.StringDataPtr(nonEmptyEnum(v.Status)),
				"statusMessage": llx.StringDataPtr(v.StatusMessage),
				"featureTypes":  llx.ArrayData(textractFeatureTypes(v.FeatureTypes), types.String),
				"createdAt":     llx.TimeDataPtr(v.CreationTime),
			})
			if err != nil {
				return nil, err
			}
			internal := mqlVersion.(*mqlAwsTextractAdapterVersion)
			internal.adapterID = id
			internal.region = a.Region.Data
			res = append(res, mqlVersion)
		}
	}
	return res, nil
}

// ---------------------------------------------------------------------------
// adapter versions

type mqlAwsTextractAdapterVersionInternal struct {
	adapterID string
	region    string
	fetched   atomic.Bool
	detail    *textract.GetAdapterVersionOutput
	lock      sync.Mutex
}

func (a *mqlAwsTextractAdapterVersion) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsTextractAdapterVersion) fetchDetail() (*textract.GetAdapterVersionOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	version := a.Version.Data
	out, err := conn.Textract(a.region).GetAdapterVersion(context.Background(), &textract.GetAdapterVersionInput{
		AdapterId:      &a.adapterID,
		AdapterVersion: &version,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("textract:GetAdapterVersion"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return out, nil
}

func (a *mqlAwsTextractAdapterVersion) kmsKey() (*mqlAwsKmsKey, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return resolveKmsKeyRef(a.MqlRuntime, d.KMSKeyId, a.region, &a.KmsKey.State)
}

func (a *mqlAwsTextractAdapterVersion) outputBucket() (*mqlAwsS3Bucket, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	bucket := ""
	if d.OutputConfig != nil {
		bucket = convert.ToValue(d.OutputConfig.S3Bucket)
	}
	return textractBucketRef(a.MqlRuntime, bucket, &a.OutputBucket)
}

func (a *mqlAwsTextractAdapterVersion) outputS3Prefix() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.OutputConfig == nil || d.OutputConfig.S3Prefix == nil {
		a.OutputS3Prefix.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.OutputConfig.S3Prefix, nil
}

func (a *mqlAwsTextractAdapterVersion) datasetManifest() (*textracttypes.S3Object, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d.DatasetConfig == nil {
		return nil, nil
	}
	return d.DatasetConfig.ManifestS3Object, nil
}

func (a *mqlAwsTextractAdapterVersion) datasetManifestS3Uri() (string, error) {
	obj, err := a.datasetManifest()
	if err != nil {
		return "", err
	}
	uri := textractS3Uri(obj)
	if uri == "" {
		a.DatasetManifestS3Uri.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return uri, nil
}

func (a *mqlAwsTextractAdapterVersion) datasetBucket() (*mqlAwsS3Bucket, error) {
	obj, err := a.datasetManifest()
	if err != nil {
		return nil, err
	}
	bucket := ""
	if obj != nil {
		bucket = convert.ToValue(obj.Bucket)
	}
	return textractBucketRef(a.MqlRuntime, bucket, &a.DatasetBucket)
}

// textractMetric is the evaluation of one feature of an adapter version. The
// SDK scores are plain float32, so a reported 0 stays 0; a set of scores is
// nil only when the API sent no metrics struct for it.
type textractMetric struct {
	featureType                                        string
	f1Score, precision, recall                         *float64
	baselineF1Score, baselinePrecision, baselineRecall *float64
}

func textractScores(m *textracttypes.EvaluationMetric) (f1, precision, recall *float64) {
	if m == nil {
		return nil, nil, nil
	}
	f, p, r := float64(m.F1Score), float64(m.Precision), float64(m.Recall)
	return &f, &p, &r
}

// textractEvaluationMetrics decodes the evaluation metrics of an adapter
// version, one per feature type.
func textractEvaluationMetrics(metrics []textracttypes.AdapterVersionEvaluationMetric) []textractMetric {
	res := make([]textractMetric, 0, len(metrics))
	for _, m := range metrics {
		e := textractMetric{featureType: string(m.FeatureType)}
		e.f1Score, e.precision, e.recall = textractScores(m.AdapterVersion)
		e.baselineF1Score, e.baselinePrecision, e.baselineRecall = textractScores(m.Baseline)
		res = append(res, e)
	}
	return res
}

func (a *mqlAwsTextractAdapterVersion) evaluationMetrics() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, m := range textractEvaluationMetrics(d.EvaluationMetrics) {
		r, err := CreateResource(a.MqlRuntime, ResourceAwsTextractAdapterVersionEvaluationMetric, map[string]*llx.RawData{
			"__id":              llx.StringData(a.__id + "/metric/" + m.featureType),
			"featureType":       llx.StringData(m.featureType),
			"f1Score":           llx.FloatDataPtr(m.f1Score),
			"precision":         llx.FloatDataPtr(m.precision),
			"recall":            llx.FloatDataPtr(m.recall),
			"baselineF1Score":   llx.FloatDataPtr(m.baselineF1Score),
			"baselinePrecision": llx.FloatDataPtr(m.baselinePrecision),
			"baselineRecall":    llx.FloatDataPtr(m.baselineRecall),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAwsTextractAdapterVersion) tags() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(d.Tags), nil
}

// ---------------------------------------------------------------------------
// projects

func (a *mqlAwsTextract) projects() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "textract", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Textract(region)
		res := []any{}
		paginator := textract.NewListProjectsPaginator(svc, &textract.ListProjectsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, p := range page.Projects {
				if convert.ToValue(p.ProjectArn) == "" {
					continue
				}
				mqlProject, err := CreateResource(a.MqlRuntime, ResourceAwsTextractProject, map[string]*llx.RawData{
					"__id":      llx.StringDataPtr(p.ProjectArn),
					"arn":       llx.StringDataPtr(p.ProjectArn),
					"name":      llx.StringDataPtr(p.ProjectName),
					"region":    llx.StringData(region),
					"createdAt": llx.TimeDataPtr(p.CreationTime),
					"updatedAt": llx.TimeDataPtr(p.LastModifiedTime),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlProject)
			}
		}
		return res, nil
	})
}

type mqlAwsTextractProjectInternal struct {
	fetched atomic.Bool
	detail  *textract.GetProjectOutput
	lock    sync.Mutex
}

func (a *mqlAwsTextractProject) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsTextractProject) fetchDetail() (*textract.GetProjectOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	projectArn := a.Arn.Data
	out, err := conn.Textract(a.Region.Data).GetProject(context.Background(), &textract.GetProjectInput{ProjectArn: &projectArn})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("textract:GetProject"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return out, nil
}

// textractProjectSettings is the flattened processing configuration of a
// project. Pointers stay nil for settings the project does not report.
type textractProjectSettings struct {
	sensitiveDataMode    *string
	piiEntityTypes       []any
	piiRedactionMaskMode *string
	splitterEnabled      *bool
	summarizationEnabled *bool
	figureCaptionEnabled *bool
	// Extraction settings. A nil list means the project does not set it.
	boundingBoxEnabled          *bool
	granularityTypes            []any
	textFormatTypes             []any
	additionalFileFormatEnabled *bool
}

func textractStateEnabled(s textracttypes.State) *bool {
	if s == "" {
		return nil
	}
	v := s == textracttypes.StateEnabled
	return &v
}

func flattenTextractProject(p *textract.GetProjectOutput) textractProjectSettings {
	res := textractProjectSettings{piiEntityTypes: []any{}}
	if p == nil {
		return res
	}
	if sd := p.SensitiveDataConfiguration; sd != nil {
		res.sensitiveDataMode = nonEmptyEnum(sd.DetectionMode)
		if pii := sd.PiiEntitiesConfiguration; pii != nil {
			for _, t := range pii.PiiEntityTypes {
				res.piiEntityTypes = append(res.piiEntityTypes, string(t))
			}
			res.piiRedactionMaskMode = nonEmptyEnum(pii.RedactionMaskMode)
		}
	}
	if sp := p.SplitterConfiguration; sp != nil {
		res.splitterEnabled = textractStateEnabled(sp.State)
	}
	if g := p.GenerativeConfiguration; g != nil {
		if g.Summarization != nil {
			res.summarizationEnabled = textractStateEnabled(g.Summarization.State)
		}
		if g.FigureCaption != nil {
			res.figureCaptionEnabled = textractStateEnabled(g.FigureCaption.State)
		}
	}
	if ex := p.ExtractionConfiguration; ex != nil {
		if ex.BoundingBox != nil {
			res.boundingBoxEnabled = textractStateEnabled(ex.BoundingBox.State)
		}
		if ex.Granularity != nil {
			res.granularityTypes = make([]any, 0, len(ex.Granularity.Types))
			for _, t := range ex.Granularity.Types {
				res.granularityTypes = append(res.granularityTypes, string(t))
			}
		}
		if of := ex.OutputFormat; of != nil {
			if of.TextFormat != nil {
				res.textFormatTypes = make([]any, 0, len(of.TextFormat.Types))
				for _, t := range of.TextFormat.Types {
					res.textFormatTypes = append(res.textFormatTypes, string(t))
				}
			}
			if of.AdditionalFileFormat != nil {
				res.additionalFileFormatEnabled = textractStateEnabled(of.AdditionalFileFormat.State)
			}
		}
	}
	return res
}

func (a *mqlAwsTextractProject) settings() (textractProjectSettings, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return textractProjectSettings{}, err
	}
	return flattenTextractProject(d), nil
}

func (a *mqlAwsTextractProject) description() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.ProjectDescription == nil {
		a.Description.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.ProjectDescription, nil
}

func (a *mqlAwsTextractProject) status() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.Status == "" {
		a.Status.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(d.Status), nil
}

func (a *mqlAwsTextractProject) sensitiveDataDetectionMode() (string, error) {
	s, err := a.settings()
	if err != nil {
		return "", err
	}
	if s.sensitiveDataMode == nil {
		a.SensitiveDataDetectionMode.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *s.sensitiveDataMode, nil
}

func (a *mqlAwsTextractProject) piiEntityTypes() ([]any, error) {
	s, err := a.settings()
	if err != nil {
		return nil, err
	}
	return s.piiEntityTypes, nil
}

func (a *mqlAwsTextractProject) piiRedactionMaskMode() (string, error) {
	s, err := a.settings()
	if err != nil {
		return "", err
	}
	if s.piiRedactionMaskMode == nil {
		a.PiiRedactionMaskMode.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *s.piiRedactionMaskMode, nil
}

func textractOptionalBool(v *bool, field *plugin.TValue[bool]) (bool, error) {
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *v, nil
}

func (a *mqlAwsTextractProject) splitterEnabled() (bool, error) {
	s, err := a.settings()
	if err != nil {
		return false, err
	}
	return textractOptionalBool(s.splitterEnabled, &a.SplitterEnabled)
}

func (a *mqlAwsTextractProject) summarizationEnabled() (bool, error) {
	s, err := a.settings()
	if err != nil {
		return false, err
	}
	return textractOptionalBool(s.summarizationEnabled, &a.SummarizationEnabled)
}

func (a *mqlAwsTextractProject) figureCaptionEnabled() (bool, error) {
	s, err := a.settings()
	if err != nil {
		return false, err
	}
	return textractOptionalBool(s.figureCaptionEnabled, &a.FigureCaptionEnabled)
}

func (a *mqlAwsTextractProject) boundingBoxEnabled() (bool, error) {
	s, err := a.settings()
	if err != nil {
		return false, err
	}
	return textractOptionalBool(s.boundingBoxEnabled, &a.BoundingBoxEnabled)
}

func (a *mqlAwsTextractProject) additionalFileFormatEnabled() (bool, error) {
	s, err := a.settings()
	if err != nil {
		return false, err
	}
	return textractOptionalBool(s.additionalFileFormatEnabled, &a.AdditionalFileFormatEnabled)
}

func (a *mqlAwsTextractProject) extractionGranularityTypes() ([]any, error) {
	s, err := a.settings()
	if err != nil {
		return nil, err
	}
	if s.granularityTypes == nil {
		a.ExtractionGranularityTypes.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s.granularityTypes, nil
}

func (a *mqlAwsTextractProject) outputTextFormatTypes() ([]any, error) {
	s, err := a.settings()
	if err != nil {
		return nil, err
	}
	if s.textFormatTypes == nil {
		a.OutputTextFormatTypes.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s.textFormatTypes, nil
}

func (a *mqlAwsTextractProject) blueprintRefs(items []textracttypes.BlueprintItem) ([]any, error) {
	res := []any{}
	for _, item := range items {
		blueprintArn := convert.ToValue(item.BlueprintArn)
		if blueprintArn == "" {
			continue
		}
		args := map[string]*llx.RawData{"arn": llx.StringData(blueprintArn)}
		if item.BlueprintVersion != nil {
			args["version"] = llx.StringDataPtr(item.BlueprintVersion)
		}
		bp, err := NewResource(a.MqlRuntime, ResourceAwsTextractBlueprint, args)
		if err != nil {
			return nil, err
		}
		res = append(res, bp)
	}
	return res, nil
}

func (a *mqlAwsTextractProject) blueprints() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d.CustomConfiguration == nil {
		return []any{}, nil
	}
	return a.blueprintRefs(d.CustomConfiguration.Blueprints)
}

func (a *mqlAwsTextractProject) fallbackBlueprints() ([]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d.CustomConfiguration == nil {
		return []any{}, nil
	}
	return a.blueprintRefs(d.CustomConfiguration.FallbackBlueprints)
}

func (a *mqlAwsTextractProject) kmsKey() (*mqlAwsKmsKey, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	var key *string
	if d.EncryptionConfiguration != nil {
		key = d.EncryptionConfiguration.KmsKeyId
	}
	return resolveKmsKeyRef(a.MqlRuntime, key, a.Region.Data, &a.KmsKey.State)
}

func (a *mqlAwsTextractProject) kmsEncryptionContext() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if d.EncryptionConfiguration == nil {
		return map[string]any{}, nil
	}
	return toInterfaceMap(d.EncryptionConfiguration.KmsEncryptionContext), nil
}

func (a *mqlAwsTextractProject) tags() (map[string]any, error) {
	return textractTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// ---------------------------------------------------------------------------
// blueprints

func (a *mqlAwsTextract) blueprints() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "textract", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Textract(region)
		res := []any{}
		paginator := textract.NewListBlueprintsPaginator(svc, &textract.ListBlueprintsInput{
			ResourceOwner: textracttypes.ResourceOwnerAccount,
		})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, b := range page.Blueprints {
				if convert.ToValue(b.BlueprintArn) == "" {
					continue
				}
				mqlBp, err := newMqlTextractBlueprint(a.MqlRuntime, region, b)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlBp)
			}
		}
		return res, nil
	})
}

// textractBlueprintKey is the cache id of one version of a blueprint.
func textractBlueprintKey(blueprintArn, version string) string {
	if version == "" {
		return blueprintArn
	}
	return blueprintArn + "/version/" + version
}

func newMqlTextractBlueprint(runtime *plugin.Runtime, region string, b textracttypes.BlueprintSummary) (*mqlAwsTextractBlueprint, error) {
	blueprintArn := convert.ToValue(b.BlueprintArn)
	res, err := CreateResource(runtime, ResourceAwsTextractBlueprint, map[string]*llx.RawData{
		"__id":          llx.StringData(textractBlueprintKey(blueprintArn, convert.ToValue(b.BlueprintVersion))),
		"arn":           llx.StringData(blueprintArn),
		"name":          llx.StringDataPtr(b.BlueprintName),
		"version":       llx.StringDataPtr(b.BlueprintVersion),
		"region":        llx.StringData(region),
		"resourceOwner": llx.StringDataPtr(nonEmptyEnum(b.ResourceOwner)),
		"createdAt":     llx.TimeDataPtr(b.CreationTime),
		"updatedAt":     llx.TimeDataPtr(b.LastModifiedTime),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsTextractBlueprint), nil
}

// textractBlueprintArnInScope checks that a blueprint ARN taken from a
// project's configuration names a blueprint of the scanned account or one AWS
// provides, in a region the scan covers. Only then is it read.
func textractBlueprintArnInScope(parsed arn.ARN, accountID string, regions []string) error {
	if parsed.Service != "textract" {
		return fmt.Errorf("aws.textract.blueprint arn %q is not a textract arn", parsed.String())
	}
	if parsed.AccountID != accountID && parsed.AccountID != "aws" {
		return fmt.Errorf("aws.textract.blueprint arn %q belongs to another account", parsed.String())
	}
	if !slices.Contains(regions, parsed.Region) {
		return fmt.Errorf("aws.textract.blueprint arn %q is in a region outside the scan", parsed.String())
	}
	return nil
}

// initAwsTextractBlueprint resolves a blueprint referenced by a project, by
// ARN and optional version.
func initAwsTextractBlueprint(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// A reference passes arn, or arn and version (at most two args); the
	// lister's CreateResource passes every field, which needs no lookup.
	if len(args) > 2 {
		return args, nil, nil
	}
	blueprintArn := rawStringArg(args["arn"])
	if blueprintArn == "" {
		return nil, nil, errors.New("arn required to fetch aws.textract.blueprint")
	}
	version := rawStringArg(args["version"])
	if cached := cachedResource(runtime, ResourceAwsTextractBlueprint, textractBlueprintKey(blueprintArn, version)); cached != nil {
		return args, cached, nil
	}
	parsed, err := arn.Parse(blueprintArn)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid textract blueprint arn %q: %w", blueprintArn, err)
	}
	conn := runtime.Connection.(*connection.AwsConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, nil, err
	}
	if err := textractBlueprintArnInScope(parsed, conn.AccountId(), regions); err != nil {
		return nil, nil, err
	}
	in := &textract.GetBlueprintInput{BlueprintArn: &blueprintArn}
	if version != "" {
		in.BlueprintVersion = &version
	}
	out, err := conn.Textract(parsed.Region).GetBlueprint(context.Background(), in)
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, nil, llx.Forbidden(err, llx.WithPermissions("textract:GetBlueprint"))
		}
		return nil, nil, err
	}
	// GetBlueprint does not say who owns the blueprint, so resourceOwner stays
	// null for a blueprint reached through a project.
	res, err := newMqlTextractBlueprint(runtime, parsed.Region, textracttypes.BlueprintSummary{
		BlueprintArn:     out.BlueprintArn,
		BlueprintName:    out.BlueprintName,
		BlueprintVersion: out.BlueprintVersion,
		CreationTime:     out.CreationTime,
		LastModifiedTime: out.LastModifiedTime,
	})
	if err != nil {
		return nil, nil, err
	}
	if !res.fetched.Load() {
		res.detail = out
		res.fetched.Store(true)
	}
	return args, res, nil
}

type mqlAwsTextractBlueprintInternal struct {
	fetched atomic.Bool
	detail  *textract.GetBlueprintOutput
	lock    sync.Mutex
}

func (a *mqlAwsTextractBlueprint) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsTextractBlueprint) fetchDetail() (*textract.GetBlueprintOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	blueprintArn := a.Arn.Data
	in := &textract.GetBlueprintInput{BlueprintArn: &blueprintArn}
	if v := a.Version.Data; v != "" {
		in.BlueprintVersion = &v
	}
	out, err := conn.Textract(a.Region.Data).GetBlueprint(context.Background(), in)
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("textract:GetBlueprint"))
		}
		return nil, err
	}
	a.detail = out
	a.fetched.Store(true)
	return out, nil
}

func (a *mqlAwsTextractBlueprint) schema() (string, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if d.Schema == nil {
		a.Schema.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *d.Schema, nil
}

func (a *mqlAwsTextractBlueprint) kmsKey() (*mqlAwsKmsKey, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return resolveKmsKeyRef(a.MqlRuntime, d.KmsKeyId, a.Region.Data, &a.KmsKey.State)
}

func (a *mqlAwsTextractBlueprint) kmsEncryptionContext() (map[string]any, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return toInterfaceMap(d.KmsEncryptionContext), nil
}

func (a *mqlAwsTextractBlueprint) tags() (map[string]any, error) {
	return textractTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}
