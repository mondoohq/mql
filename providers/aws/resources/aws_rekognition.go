// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/rekognition"
	rektypes "github.com/aws/aws-sdk-go-v2/service/rekognition/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsRekognition) id() (string, error) {
	return "aws.rekognition", nil
}

// float32Data converts an optional float32 from the SDK into a float value,
// keeping an absent value null.
func float32Data(v *float32) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	return llx.FloatData(float64(*v))
}

// rekognitionTags reads the tags of a Rekognition resource.
func rekognitionTags(runtime *plugin.Runtime, region, resourceArn string) (map[string]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.Rekognition(region)
	out, err := svc.ListTagsForResource(context.Background(), &rekognition.ListTagsForResourceInput{
		ResourceArn: &resourceArn,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("rekognition:ListTagsForResource"))
		}
		return nil, err
	}
	return toInterfaceMap(out.Tags), nil
}

// rekognitionCollectionArn builds the ARN of a face collection. The partition
// comes from a sibling ARN in the same account and region, so collections
// outside the aws partition resolve too.
func rekognitionCollectionArn(partition, region, accountID, collectionID string) string {
	if partition == "" {
		partition = "aws"
	}
	return fmt.Sprintf("arn:%s:rekognition:%s:%s:collection/%s", partition, region, accountID, collectionID)
}

// rekognitionCollectionIDFromArn returns the collection ID of a collection
// ARN, or "" when the value is not one.
func rekognitionCollectionIDFromArn(collectionArn string) (string, string) {
	parsed, err := arn.Parse(collectionArn)
	if err != nil || parsed.Service != "rekognition" {
		return "", ""
	}
	id, ok := strings.CutPrefix(parsed.Resource, "collection/")
	if !ok || id == "" {
		return "", ""
	}
	return id, parsed.Region
}

// rekognitionProjectName returns the project name of a project ARN, which
// has the form arn:aws:rekognition:<region>:<account>:project/<name>/<timestamp>.
func rekognitionProjectName(projectArn string) string {
	parsed, err := arn.Parse(projectArn)
	if err != nil {
		return ""
	}
	parts := strings.Split(parsed.Resource, "/")
	if len(parts) < 2 || parts[0] != "project" {
		return ""
	}
	return parts[1]
}

// rekognitionVersionParts splits a project version ARN of the form
// arn:aws:rekognition:<region>:<account>:project/<project>/version/<version>/<timestamp>
// into its region, project name, and version name. The project ARN carries the
// project's own creation timestamp, which the version ARN does not, so the
// project is looked up by name.
func rekognitionVersionParts(versionArn string) (region, projectName, versionName string, ok bool) {
	parsed, err := arn.Parse(versionArn)
	if err != nil || parsed.Service != "rekognition" {
		return "", "", "", false
	}
	parts := strings.Split(parsed.Resource, "/")
	if len(parts) < 4 || parts[0] != "project" || parts[2] != "version" || parts[1] == "" || parts[3] == "" {
		return "", "", "", false
	}
	return parsed.Region, parts[1], parts[3], true
}

// rekognitionManifestUris returns the S3 manifests of a training or testing
// asset list as s3:// URIs, skipping assets that carry no S3 object.
func rekognitionManifestUris(assets []rektypes.Asset) []string {
	res := []string{}
	for _, asset := range assets {
		if asset.GroundTruthManifest == nil {
			continue
		}
		if uri := rekognitionS3ObjectUri(asset.GroundTruthManifest.S3Object); uri != "" {
			res = append(res, uri)
		}
	}
	return res
}

// rekognitionS3ObjectUri renders an S3 object reference as an s3:// URI, or
// "" when no bucket is set.
func rekognitionS3ObjectUri(obj *rektypes.S3Object) string {
	if obj == nil || obj.Bucket == nil || *obj.Bucket == "" {
		return ""
	}
	return "s3://" + *obj.Bucket + "/" + convert.ToValue(obj.Name)
}

// rekognitionRegionsOfInterest renders the regions of interest of a stream
// processor as dicts with either a bounding box or a polygon.
func rekognitionRegionsOfInterest(rois []rektypes.RegionOfInterest) []any {
	res := make([]any, 0, len(rois))
	for _, roi := range rois {
		entry := map[string]any{}
		if bb := roi.BoundingBox; bb != nil {
			entry["boundingBox"] = map[string]any{
				"left":   float32Value(bb.Left),
				"top":    float32Value(bb.Top),
				"width":  float32Value(bb.Width),
				"height": float32Value(bb.Height),
			}
		}
		if len(roi.Polygon) > 0 {
			points := make([]any, 0, len(roi.Polygon))
			for _, p := range roi.Polygon {
				points = append(points, map[string]any{
					"x": float32Value(p.X),
					"y": float32Value(p.Y),
				})
			}
			entry["polygon"] = points
		}
		res = append(res, entry)
	}
	return res
}

// float32Value returns an optional float32 as an any holding float64, or nil.
func float32Value(v *float32) any {
	if v == nil {
		return nil
	}
	return float64(*v)
}

// ---------------------------------------------------------------------------
// collections

func (a *mqlAwsRekognition) collections() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "rekognition", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Rekognition(region)
		ids := []string{}
		paginator := rekognition.NewListCollectionsPaginator(svc, &rekognition.ListCollectionsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			ids = append(ids, page.CollectionIds...)
		}

		res := []any{}
		for _, id := range ids {
			mqlCollection, err := fetchRekognitionCollection(ctx, a.MqlRuntime, svc, region, id)
			if err != nil {
				return nil, err
			}
			if mqlCollection != nil {
				res = append(res, mqlCollection)
			}
		}
		return res, nil
	})
}

// fetchRekognitionCollection describes one collection and creates its
// resource. A collection deleted between the list and the describe call is
// skipped by returning nil.
func fetchRekognitionCollection(ctx context.Context, runtime *plugin.Runtime, svc *rekognition.Client, region, id string) (*mqlAwsRekognitionCollection, error) {
	out, err := svc.DescribeCollection(ctx, &rekognition.DescribeCollectionInput{CollectionId: &id})
	if err != nil {
		var notFound *rektypes.ResourceNotFoundException
		if errors.As(err, &notFound) {
			return nil, nil
		}
		return nil, err
	}
	collectionArn := convert.ToValue(out.CollectionARN)
	res, err := CreateResource(runtime, ResourceAwsRekognitionCollection, map[string]*llx.RawData{
		"__id":             llx.StringData(collectionArn),
		"arn":              llx.StringData(collectionArn),
		"id":               llx.StringData(id),
		"region":           llx.StringData(region),
		"faceModelVersion": llx.StringDataPtr(out.FaceModelVersion),
		"faceCount":        llx.IntDataPtr(out.FaceCount),
		"userCount":        llx.IntDataPtr(out.UserCount),
		"createdAt":        llx.TimeDataPtr(out.CreationTimestamp),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsRekognitionCollection), nil
}

func initAwsRekognitionCollection(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if cached := cachedArgByArn(runtime, ResourceAwsRekognitionCollection, args); cached != nil {
		return args, cached, nil
	}
	collectionArn := rawStringArg(args["arn"])
	if collectionArn == "" {
		return nil, nil, errors.New("arn required to fetch aws.rekognition.collection")
	}
	id, region := rekognitionCollectionIDFromArn(collectionArn)
	if id == "" {
		return nil, nil, fmt.Errorf("invalid rekognition collection arn %q", collectionArn)
	}
	conn := runtime.Connection.(*connection.AwsConnection)
	res, err := fetchRekognitionCollection(context.Background(), runtime, conn.Rekognition(region), region, id)
	if err != nil {
		return nil, nil, err
	}
	if res == nil {
		return nil, nil, fmt.Errorf("aws.rekognition.collection with arn %q not found", collectionArn)
	}
	return args, res, nil
}

func (a *mqlAwsRekognitionCollection) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsRekognitionCollection) tags() (map[string]any, error) {
	return rekognitionTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// ---------------------------------------------------------------------------
// projects

func (a *mqlAwsRekognition) projects() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "rekognition", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Rekognition(region)
		res := []any{}
		paginator := rekognition.NewDescribeProjectsPaginator(svc, &rekognition.DescribeProjectsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, p := range page.ProjectDescriptions {
				mqlProject, err := newMqlRekognitionProject(a.MqlRuntime, region, p)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlProject)
			}
		}
		return res, nil
	})
}

func newMqlRekognitionProject(runtime *plugin.Runtime, region string, p rektypes.ProjectDescription) (*mqlAwsRekognitionProject, error) {
	projectArn := convert.ToValue(p.ProjectArn)

	datasets := make([]any, 0, len(p.Datasets))
	for _, d := range p.Datasets {
		datasetArn := convert.ToValue(d.DatasetArn)
		mqlDataset, err := CreateResource(runtime, ResourceAwsRekognitionProjectDataset, map[string]*llx.RawData{
			"__id":              llx.StringData(datasetArn),
			"arn":               llx.StringData(datasetArn),
			"type":              llx.StringDataPtr(nonEmptyEnum(d.DatasetType)),
			"status":            llx.StringDataPtr(nonEmptyEnum(d.Status)),
			"statusMessage":     llx.StringDataPtr(d.StatusMessage),
			"statusMessageCode": llx.StringDataPtr(nonEmptyEnum(d.StatusMessageCode)),
			"createdAt":         llx.TimeDataPtr(d.CreationTimestamp),
		})
		if err != nil {
			return nil, err
		}
		mqlDataset.(*mqlAwsRekognitionProjectDataset).region = region
		datasets = append(datasets, mqlDataset)
	}

	res, err := CreateResource(runtime, ResourceAwsRekognitionProject, map[string]*llx.RawData{
		"__id":       llx.StringData(projectArn),
		"arn":        llx.StringData(projectArn),
		"name":       llx.StringData(rekognitionProjectName(projectArn)),
		"region":     llx.StringData(region),
		"feature":    llx.StringDataPtr(nonEmptyEnum(p.Feature)),
		"autoUpdate": llx.StringDataPtr(nonEmptyEnum(p.AutoUpdate)),
		"status":     llx.StringDataPtr(nonEmptyEnum(p.Status)),
		"createdAt":  llx.TimeDataPtr(p.CreationTimestamp),
		"datasets":   llx.ArrayData(datasets, types.Resource(ResourceAwsRekognitionProjectDataset)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsRekognitionProject), nil
}

func (a *mqlAwsRekognitionProject) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsRekognitionProject) tags() (map[string]any, error) {
	return rekognitionTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

func (a *mqlAwsRekognitionProject) versions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Rekognition(a.Region.Data)
	projectArn := a.Arn.Data
	res := []any{}
	paginator := rekognition.NewDescribeProjectVersionsPaginator(svc, &rekognition.DescribeProjectVersionsInput{
		ProjectArn: &projectArn,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("rekognition:DescribeProjectVersions"))
			}
			return nil, err
		}
		for _, v := range page.ProjectVersionDescriptions {
			mqlVersion, err := newMqlRekognitionProjectVersion(a.MqlRuntime, a.Region.Data, v)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlVersion)
		}
	}
	return res, nil
}

func (a *mqlAwsRekognitionProject) policies() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Rekognition(a.Region.Data)
	projectArn := a.Arn.Data
	res := []any{}
	paginator := rekognition.NewListProjectPoliciesPaginator(svc, &rekognition.ListProjectPoliciesInput{
		ProjectArn: &projectArn,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("rekognition:ListProjectPolicies"))
			}
			return nil, err
		}
		for _, p := range page.ProjectPolicies {
			name := convert.ToValue(p.PolicyName)
			mqlPolicy, err := CreateResource(a.MqlRuntime, ResourceAwsRekognitionProjectPolicy, map[string]*llx.RawData{
				"__id":       llx.StringData(projectArn + "/policy/" + name),
				"name":       llx.StringData(name),
				"revisionId": llx.StringDataPtr(p.PolicyRevisionId),
				"document":   llx.StringDataPtr(p.PolicyDocument),
				"createdAt":  llx.TimeDataPtr(p.CreationTimestamp),
				"updatedAt":  llx.TimeDataPtr(p.LastUpdatedTimestamp),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlPolicy)
		}
	}
	return res, nil
}

func (a *mqlAwsRekognitionProject) hasWildcardPolicy() (bool, error) {
	policies := a.GetPolicies()
	if policies.Error != nil {
		return false, policies.Error
	}
	for _, p := range policies.Data {
		wildcard := p.(*mqlAwsRekognitionProjectPolicy).GetHasWildcardPolicy()
		if wildcard.Error != nil {
			return false, wildcard.Error
		}
		if wildcard.Data {
			return true, nil
		}
	}
	return false, nil
}

func (a *mqlAwsRekognitionProjectPolicy) id() (string, error) {
	return a.__id, nil
}

func (a *mqlAwsRekognitionProjectPolicy) policyStatements() ([]any, error) {
	return newPolicyStatementResources(a.MqlRuntime, a.__id, a.Document.Data)
}

func (a *mqlAwsRekognitionProjectPolicy) hasWildcardPolicy() (bool, error) {
	return resourceIsPublic(a.GetPolicyStatements())
}

// ---------------------------------------------------------------------------
// datasets

type mqlAwsRekognitionProjectDatasetInternal struct {
	region  string
	fetched bool
	detail  *rektypes.DatasetDescription
	lock    sync.Mutex
}

func (a *mqlAwsRekognitionProjectDataset) id() (string, error) {
	return a.Arn.Data, nil
}

// fetchDetail reads the dataset statistics once, shared by every field that
// needs them.
func (a *mqlAwsRekognitionProjectDataset) fetchDetail() (*rektypes.DatasetDescription, error) {
	if a.fetched {
		return a.detail, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	datasetArn := a.Arn.Data
	out, err := conn.Rekognition(a.region).DescribeDataset(context.Background(), &rekognition.DescribeDatasetInput{
		DatasetArn: &datasetArn,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("rekognition:DescribeDataset"))
		}
		return nil, err
	}
	a.detail = out.DatasetDescription
	a.fetched = true
	return a.detail, nil
}

// datasetStat reads one statistic of the dataset, marking the field null when
// the dataset reports no statistics.
func (a *mqlAwsRekognitionProjectDataset) datasetStat(field *plugin.TValue[int64], pick func(*rektypes.DatasetStats) *int32) (int64, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if detail == nil || detail.DatasetStats == nil || pick(detail.DatasetStats) == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*pick(detail.DatasetStats)), nil
}

func (a *mqlAwsRekognitionProjectDataset) updatedAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.LastUpdatedTimestamp == nil {
		a.UpdatedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return detail.LastUpdatedTimestamp, nil
}

func (a *mqlAwsRekognitionProjectDataset) totalEntries() (int64, error) {
	return a.datasetStat(&a.TotalEntries, func(s *rektypes.DatasetStats) *int32 { return s.TotalEntries })
}

func (a *mqlAwsRekognitionProjectDataset) labeledEntries() (int64, error) {
	return a.datasetStat(&a.LabeledEntries, func(s *rektypes.DatasetStats) *int32 { return s.LabeledEntries })
}

func (a *mqlAwsRekognitionProjectDataset) totalLabels() (int64, error) {
	return a.datasetStat(&a.TotalLabels, func(s *rektypes.DatasetStats) *int32 { return s.TotalLabels })
}

func (a *mqlAwsRekognitionProjectDataset) errorEntries() (int64, error) {
	return a.datasetStat(&a.ErrorEntries, func(s *rektypes.DatasetStats) *int32 { return s.ErrorEntries })
}

func (a *mqlAwsRekognitionProjectDataset) tags() (map[string]any, error) {
	return rekognitionTags(a.MqlRuntime, a.region, a.Arn.Data)
}

// ---------------------------------------------------------------------------
// project versions

type mqlAwsRekognitionProjectVersionInternal struct {
	cacheKmsKeyId                *string
	cacheOutputS3Uri             string
	cacheSourceProjectVersionArn string
}

func newMqlRekognitionProjectVersion(runtime *plugin.Runtime, region string, v rektypes.ProjectVersionDescription) (*mqlAwsRekognitionProjectVersion, error) {
	versionArn := convert.ToValue(v.ProjectVersionArn)
	_, _, versionName, _ := rekognitionVersionParts(versionArn)

	var confidenceThreshold *float32
	if v.FeatureConfig != nil && v.FeatureConfig.ContentModeration != nil {
		confidenceThreshold = v.FeatureConfig.ContentModeration.ConfidenceThreshold
	}

	f1Score, evaluationSummary := llx.NilData, llx.NilData
	if ev := v.EvaluationResult; ev != nil {
		f1Score = float32Data(ev.F1Score)
		if ev.Summary != nil {
			if uri := rekognitionS3ObjectUri(ev.Summary.S3Object); uri != "" {
				evaluationSummary = llx.StringData(uri)
			}
		}
	}
	manifestSummary := llx.NilData
	if v.ManifestSummary != nil {
		if uri := rekognitionS3ObjectUri(v.ManifestSummary.S3Object); uri != "" {
			manifestSummary = llx.StringData(uri)
		}
	}

	trainingManifests := []string{}
	if t := v.TrainingDataResult; t != nil && t.Input != nil {
		trainingManifests = rekognitionManifestUris(t.Input.Assets)
	}
	testingManifests := []string{}
	testingAutoCreate := llx.NilData
	if t := v.TestingDataResult; t != nil && t.Input != nil {
		testingManifests = rekognitionManifestUris(t.Input.Assets)
		testingAutoCreate = llx.BoolData(t.Input.AutoCreate)
	}

	outputPrefix := llx.NilData
	outputUri := ""
	if oc := v.OutputConfig; oc != nil {
		outputPrefix = llx.StringDataPtr(oc.S3KeyPrefix)
		if b := convert.ToValue(oc.S3Bucket); b != "" {
			outputUri = "s3://" + b + "/"
		}
	}

	res, err := CreateResource(runtime, ResourceAwsRekognitionProjectVersion, map[string]*llx.RawData{
		"__id":                          llx.StringData(versionArn),
		"arn":                           llx.StringData(versionArn),
		"name":                          llx.StringData(versionName),
		"region":                        llx.StringData(region),
		"feature":                       llx.StringDataPtr(nonEmptyEnum(v.Feature)),
		"description":                   llx.StringDataPtr(v.VersionDescription),
		"status":                        llx.StringDataPtr(nonEmptyEnum(v.Status)),
		"statusMessage":                 llx.StringDataPtr(v.StatusMessage),
		"baseModelVersion":              llx.StringDataPtr(v.BaseModelVersion),
		"confidenceThreshold":           float32Data(confidenceThreshold),
		"createdAt":                     llx.TimeDataPtr(v.CreationTimestamp),
		"trainingEndedAt":               llx.TimeDataPtr(v.TrainingEndTimestamp),
		"billableTrainingTimeInSeconds": llx.IntDataPtr(v.BillableTrainingTimeInSeconds),
		"minInferenceUnits":             llx.IntDataPtr(v.MinInferenceUnits),
		"maxInferenceUnits":             llx.IntDataPtr(v.MaxInferenceUnits),
		"f1Score":                       f1Score,
		"evaluationSummaryS3Uri":        evaluationSummary,
		"manifestSummaryS3Uri":          manifestSummary,
		"outputS3KeyPrefix":             outputPrefix,
		"trainingManifestS3Uris":        llx.ArrayData(convert.SliceAnyToInterface(trainingManifests), types.String),
		"testingManifestS3Uris":         llx.ArrayData(convert.SliceAnyToInterface(testingManifests), types.String),
		"testingDataAutoCreated":        testingAutoCreate,
	})
	if err != nil {
		return nil, err
	}
	mqlVersion := res.(*mqlAwsRekognitionProjectVersion)
	mqlVersion.cacheKmsKeyId = v.KmsKeyId
	mqlVersion.cacheOutputS3Uri = outputUri
	mqlVersion.cacheSourceProjectVersionArn = convert.ToValue(v.SourceProjectVersionArn)
	return mqlVersion, nil
}

func initAwsRekognitionProjectVersion(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if cached := cachedArgByArn(runtime, ResourceAwsRekognitionProjectVersion, args); cached != nil {
		return args, cached, nil
	}
	versionArn := rawStringArg(args["arn"])
	if versionArn == "" {
		return nil, nil, errors.New("arn required to fetch aws.rekognition.project.version")
	}
	region, projectName, versionName, ok := rekognitionVersionParts(versionArn)
	if !ok {
		return nil, nil, fmt.Errorf("invalid rekognition project version arn %q", versionArn)
	}

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.Rekognition(region)
	ctx := context.Background()
	projects, err := svc.DescribeProjects(ctx, &rekognition.DescribeProjectsInput{
		ProjectNames: []string{projectName},
	})
	if err != nil {
		return nil, nil, err
	}
	for _, p := range projects.ProjectDescriptions {
		paginator := rekognition.NewDescribeProjectVersionsPaginator(svc, &rekognition.DescribeProjectVersionsInput{
			ProjectArn:   p.ProjectArn,
			VersionNames: []string{versionName},
		})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, nil, err
			}
			for _, v := range page.ProjectVersionDescriptions {
				if convert.ToValue(v.ProjectVersionArn) != versionArn {
					continue
				}
				res, err := newMqlRekognitionProjectVersion(runtime, region, v)
				if err != nil {
					return nil, nil, err
				}
				return args, res, nil
			}
		}
	}
	return nil, nil, fmt.Errorf("aws.rekognition.project.version with arn %q not found", versionArn)
}

func (a *mqlAwsRekognitionProjectVersion) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsRekognitionProjectVersion) kmsKey() (*mqlAwsKmsKey, error) {
	return resolveKmsKeyRef(a.MqlRuntime, a.cacheKmsKeyId, a.Region.Data, &a.KmsKey.State)
}

func (a *mqlAwsRekognitionProjectVersion) outputBucket() (*mqlAwsS3Bucket, error) {
	return s3BucketRefFromUri(a.MqlRuntime, a.cacheOutputS3Uri, &a.OutputBucket)
}

// s3BucketsFromUris resolves the distinct buckets named by a list of s3:// URIs.
func s3BucketsFromUris(runtime *plugin.Runtime, uris []any) ([]any, error) {
	res := []any{}
	seen := map[string]struct{}{}
	for _, u := range uris {
		s, _ := u.(string)
		name := s3BucketNameFromUri(s)
		if name == "" {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		bucket, err := NewResource(runtime, ResourceAwsS3Bucket, map[string]*llx.RawData{
			"name": llx.StringData(name),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, bucket)
	}
	return res, nil
}

func (a *mqlAwsRekognitionProjectVersion) trainingBuckets() ([]any, error) {
	return s3BucketsFromUris(a.MqlRuntime, a.TrainingManifestS3Uris.Data)
}

func (a *mqlAwsRekognitionProjectVersion) testingBuckets() ([]any, error) {
	return s3BucketsFromUris(a.MqlRuntime, a.TestingManifestS3Uris.Data)
}

func (a *mqlAwsRekognitionProjectVersion) sourceProjectVersion() (*mqlAwsRekognitionProjectVersion, error) {
	if a.cacheSourceProjectVersionArn == "" {
		a.SourceProjectVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsRekognitionProjectVersion, map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheSourceProjectVersionArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsRekognitionProjectVersion), nil
}

func (a *mqlAwsRekognitionProjectVersion) tags() (map[string]any, error) {
	return rekognitionTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// ---------------------------------------------------------------------------
// stream processors

type mqlAwsRekognitionStreamProcessorInternal struct {
	cacheKmsKeyId            *string
	cacheRoleArn             string
	cacheInputVideoStreamArn string
	cacheOutputDataStreamArn string
	cacheOutputS3Uri         string
	cacheSnsTopicArn         string
	cacheCollectionArn       string
}

func (a *mqlAwsRekognition) streamProcessors() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "rekognition", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Rekognition(region)
		names := []string{}
		paginator := rekognition.NewListStreamProcessorsPaginator(svc, &rekognition.ListStreamProcessorsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, sp := range page.StreamProcessors {
				if sp.Name != nil {
					names = append(names, *sp.Name)
				}
			}
		}

		res := []any{}
		for _, name := range names {
			out, err := svc.DescribeStreamProcessor(ctx, &rekognition.DescribeStreamProcessorInput{Name: &name})
			if err != nil {
				var notFound *rektypes.ResourceNotFoundException
				if errors.As(err, &notFound) {
					continue
				}
				return nil, err
			}
			mqlSp, err := newMqlRekognitionStreamProcessor(a.MqlRuntime, conn.AccountId(), region, out)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlSp)
		}
		return res, nil
	})
}

// rekognitionStreamProcessorSettings is the flattened face search and
// connected home configuration of a stream processor.
type rekognitionStreamProcessorSettings struct {
	collectionID               string
	faceMatchThreshold         *float32
	connectedHomeLabels        []string
	connectedHomeMinConfidence *float32
}

func flattenRekognitionStreamProcessorSettings(s *rektypes.StreamProcessorSettings) rekognitionStreamProcessorSettings {
	res := rekognitionStreamProcessorSettings{connectedHomeLabels: []string{}}
	if s == nil {
		return res
	}
	if fs := s.FaceSearch; fs != nil {
		res.collectionID = convert.ToValue(fs.CollectionId)
		res.faceMatchThreshold = fs.FaceMatchThreshold
	}
	if ch := s.ConnectedHome; ch != nil {
		if ch.Labels != nil {
			res.connectedHomeLabels = ch.Labels
		}
		res.connectedHomeMinConfidence = ch.MinConfidence
	}
	return res
}

func newMqlRekognitionStreamProcessor(runtime *plugin.Runtime, accountID, region string, out *rekognition.DescribeStreamProcessorOutput) (*mqlAwsRekognitionStreamProcessor, error) {
	spArn := convert.ToValue(out.StreamProcessorArn)
	settings := flattenRekognitionStreamProcessorSettings(out.Settings)

	dataSharing := llx.NilData
	if out.DataSharingPreference != nil {
		dataSharing = llx.BoolData(out.DataSharingPreference.OptIn)
	}

	outputPrefix := llx.NilData
	outputUri, outputDataStreamArn := "", ""
	if o := out.Output; o != nil {
		if d := o.S3Destination; d != nil {
			outputPrefix = llx.StringDataPtr(d.KeyPrefix)
			if b := convert.ToValue(d.Bucket); b != "" {
				outputUri = "s3://" + b + "/"
			}
		}
		if k := o.KinesisDataStream; k != nil {
			outputDataStreamArn = convert.ToValue(k.Arn)
		}
	}

	res, err := CreateResource(runtime, ResourceAwsRekognitionStreamProcessor, map[string]*llx.RawData{
		"__id":                       llx.StringData(spArn),
		"arn":                        llx.StringData(spArn),
		"name":                       llx.StringDataPtr(out.Name),
		"region":                     llx.StringData(region),
		"status":                     llx.StringDataPtr(nonEmptyEnum(out.Status)),
		"statusMessage":              llx.StringDataPtr(out.StatusMessage),
		"createdAt":                  llx.TimeDataPtr(out.CreationTimestamp),
		"updatedAt":                  llx.TimeDataPtr(out.LastUpdateTimestamp),
		"outputS3KeyPrefix":          outputPrefix,
		"dataSharingOptIn":           dataSharing,
		"faceMatchThreshold":         float32Data(settings.faceMatchThreshold),
		"connectedHomeLabels":        llx.ArrayData(convert.SliceAnyToInterface(settings.connectedHomeLabels), types.String),
		"connectedHomeMinConfidence": float32Data(settings.connectedHomeMinConfidence),
		"regionsOfInterest":          llx.ArrayData(rekognitionRegionsOfInterest(out.RegionsOfInterest), types.Dict),
	})
	if err != nil {
		return nil, err
	}
	mqlSp := res.(*mqlAwsRekognitionStreamProcessor)
	mqlSp.cacheKmsKeyId = out.KmsKeyId
	mqlSp.cacheRoleArn = convert.ToValue(out.RoleArn)
	mqlSp.cacheOutputS3Uri = outputUri
	mqlSp.cacheOutputDataStreamArn = outputDataStreamArn
	if in := out.Input; in != nil && in.KinesisVideoStream != nil {
		mqlSp.cacheInputVideoStreamArn = convert.ToValue(in.KinesisVideoStream.Arn)
	}
	if nc := out.NotificationChannel; nc != nil {
		mqlSp.cacheSnsTopicArn = convert.ToValue(nc.SNSTopicArn)
	}
	if settings.collectionID != "" {
		partition := ""
		if parsed, err := arn.Parse(spArn); err == nil {
			partition = parsed.Partition
		}
		mqlSp.cacheCollectionArn = rekognitionCollectionArn(partition, region, accountID, settings.collectionID)
	}
	return mqlSp, nil
}

func (a *mqlAwsRekognitionStreamProcessor) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsRekognitionStreamProcessor) tags() (map[string]any, error) {
	return rekognitionTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

func (a *mqlAwsRekognitionStreamProcessor) kmsKey() (*mqlAwsKmsKey, error) {
	return resolveKmsKeyRef(a.MqlRuntime, a.cacheKmsKeyId, a.Region.Data, &a.KmsKey.State)
}

func (a *mqlAwsRekognitionStreamProcessor) iamRole() (*mqlAwsIamRole, error) {
	return mwaaRole(a.MqlRuntime, a.cacheRoleArn, &a.IamRole)
}

func (a *mqlAwsRekognitionStreamProcessor) outputBucket() (*mqlAwsS3Bucket, error) {
	return s3BucketRefFromUri(a.MqlRuntime, a.cacheOutputS3Uri, &a.OutputBucket)
}

func (a *mqlAwsRekognitionStreamProcessor) inputVideoStream() (*mqlAwsKinesisVideoStream, error) {
	if a.cacheInputVideoStreamArn == "" {
		a.InputVideoStream.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsKinesisVideoStream, map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheInputVideoStreamArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKinesisVideoStream), nil
}

func (a *mqlAwsRekognitionStreamProcessor) outputDataStream() (*mqlAwsKinesisStream, error) {
	if a.cacheOutputDataStreamArn == "" {
		a.OutputDataStream.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsKinesisStream, map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheOutputDataStreamArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKinesisStream), nil
}

func (a *mqlAwsRekognitionStreamProcessor) notificationTopic() (*mqlAwsSnsTopic, error) {
	if a.cacheSnsTopicArn == "" {
		a.NotificationTopic.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsSnsTopic, map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheSnsTopicArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSnsTopic), nil
}

func (a *mqlAwsRekognitionStreamProcessor) faceSearchCollection() (*mqlAwsRekognitionCollection, error) {
	if a.cacheCollectionArn == "" {
		a.FaceSearchCollection.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsRekognitionCollection, map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheCollectionArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsRekognitionCollection), nil
}
