// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/comprehend"
	comprehendtypes "github.com/aws/aws-sdk-go-v2/service/comprehend/types"
	"github.com/aws/smithy-go"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsComprehend) id() (string, error) {
	return "aws.comprehend", nil
}

// comprehendRegionalList runs fn in every enabled region and concatenates the
// results. A region that denies access or does not serve Comprehend is skipped.
func comprehendRegionalList(conn *connection.AwsConnection, what string, fn func(region string, svc *comprehend.Client) ([]any, error)) ([]any, error) {
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}
	jobs := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		jobs = append(jobs, jobpool.NewJob(func() (jobpool.JobResult, error) {
			res, err := fn(region, conn.Comprehend(region))
			if err != nil {
				if Is400AccessDeniedError(err) {
					log.Warn().Str("region", region).Msgf("error accessing region for Amazon Comprehend %s", what)
					return []any{}, nil
				}
				if IsServiceNotAvailableInRegionError(err) || isComprehendUnsupportedInRegion(err) {
					log.Debug().Str("region", region).Msgf("Amazon Comprehend %s are not available in region", what)
					return []any{}, nil
				}
				return nil, err
			}
			return jobpool.JobResult(res), nil
		}))
	}
	pool := jobpool.CreatePool(jobs, 5)
	pool.Run()
	if pool.HasErrors() {
		return nil, pool.GetErrors()
	}
	res := []any{}
	for i := range pool.Jobs {
		if pool.Jobs[i].Result != nil {
			res = append(res, pool.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

// --- Endpoints ---

type mqlAwsComprehendEndpointInternal struct {
	cacheModelArn       string
	cacheRoleArn        string
	cacheDesiredRoleArn string
	cacheFlywheelArn    string
}

func (a *mqlAwsComprehend) endpoints() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return comprehendRegionalList(conn, "endpoints", func(region string, svc *comprehend.Client) ([]any, error) {
		res := []any{}
		paginator := comprehend.NewListEndpointsPaginator(svc, &comprehend.ListEndpointsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, e := range page.EndpointPropertiesList {
				epArn := convert.ToValue(e.EndpointArn)
				if epArn == "" {
					continue
				}
				mqlEp, err := CreateResource(a.MqlRuntime, ResourceAwsComprehendEndpoint, map[string]*llx.RawData{
					"__id":                  llx.StringData(epArn),
					"arn":                   llx.StringData(epArn),
					"name":                  llx.StringData(comprehendResourceName(epArn)),
					"region":                llx.StringData(region),
					"status":                llx.StringData(string(e.Status)),
					"message":               llx.StringDataPtr(e.Message),
					"currentInferenceUnits": llx.IntDataPtr(e.CurrentInferenceUnits),
					"desiredInferenceUnits": llx.IntDataPtr(e.DesiredInferenceUnits),
					"createdAt":             llx.TimeDataPtr(e.CreationTime),
					"updatedAt":             llx.TimeDataPtr(e.LastModifiedTime),
				})
				if err != nil {
					return nil, err
				}
				me := mqlEp.(*mqlAwsComprehendEndpoint)
				me.cacheModelArn = convert.ToValue(e.ModelArn)
				me.cacheRoleArn = convert.ToValue(e.DataAccessRoleArn)
				me.cacheDesiredRoleArn = convert.ToValue(e.DesiredDataAccessRoleArn)
				me.cacheFlywheelArn = convert.ToValue(e.FlywheelArn)
				res = append(res, me)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsComprehendEndpoint) documentClassifier() (*mqlAwsComprehendDocumentClassifier, error) {
	return comprehendClassifierByArn(a.MqlRuntime, a.cacheModelArn, &a.DocumentClassifier)
}

func (a *mqlAwsComprehendEndpoint) entityRecognizer() (*mqlAwsComprehendEntityRecognizer, error) {
	return comprehendRecognizerByArn(a.MqlRuntime, a.cacheModelArn, &a.EntityRecognizer)
}

func (a *mqlAwsComprehendEndpoint) iamRole() (*mqlAwsIamRole, error) {
	return comprehendIamRole(a.MqlRuntime, a.cacheRoleArn, &a.IamRole)
}

func (a *mqlAwsComprehendEndpoint) desiredIamRole() (*mqlAwsIamRole, error) {
	return comprehendIamRole(a.MqlRuntime, a.cacheDesiredRoleArn, &a.DesiredIamRole)
}

func (a *mqlAwsComprehendEndpoint) flywheel() (*mqlAwsComprehendFlywheel, error) {
	return comprehendFlywheelByArn(a.MqlRuntime, a.cacheFlywheelArn, &a.Flywheel)
}

func (a *mqlAwsComprehendEndpoint) tags() (map[string]any, error) {
	return comprehendTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// --- Document classifiers ---

type mqlAwsComprehendDocumentClassifierInternal struct {
	props  comprehendtypes.DocumentClassifierProperties
	policy comprehendPolicyCache
}

func (a *mqlAwsComprehend) documentClassifiers() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return comprehendRegionalList(conn, "document classifiers", func(region string, svc *comprehend.Client) ([]any, error) {
		res := []any{}
		paginator := comprehend.NewListDocumentClassifiersPaginator(svc, &comprehend.ListDocumentClassifiersInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, c := range page.DocumentClassifierPropertiesList {
				cArn := convert.ToValue(c.DocumentClassifierArn)
				if cArn == "" {
					continue
				}
				name, _ := parseComprehendModelArn(cArn)
				m := comprehendClassifierMetrics(c.ClassifierMetadata)
				mqlC, err := CreateResource(a.MqlRuntime, ResourceAwsComprehendDocumentClassifier, map[string]*llx.RawData{
					"__id":                     llx.StringData(cArn),
					"arn":                      llx.StringData(cArn),
					"name":                     llx.StringData(name),
					"versionName":              llx.StringDataPtr(c.VersionName),
					"region":                   llx.StringData(region),
					"status":                   llx.StringData(string(c.Status)),
					"message":                  llx.StringDataPtr(c.Message),
					"mode":                     llx.StringData(string(c.Mode)),
					"languageCode":             llx.StringData(string(c.LanguageCode)),
					"submittedAt":              llx.TimeDataPtr(c.SubmitTime),
					"trainingStartedAt":        llx.TimeDataPtr(c.TrainingStartTime),
					"trainingEndedAt":          llx.TimeDataPtr(c.TrainingEndTime),
					"endedAt":                  llx.TimeDataPtr(c.EndTime),
					"numberOfLabels":           m.numberOfLabels,
					"numberOfTrainedDocuments": m.numberOfTrainedDocuments,
					"numberOfTestDocuments":    m.numberOfTestDocuments,
					"accuracy":                 m.accuracy,
					"f1Score":                  m.f1Score,
					"precision":                m.precision,
					"recall":                   m.recall,
				})
				if err != nil {
					return nil, err
				}
				mc := mqlC.(*mqlAwsComprehendDocumentClassifier)
				mc.props = c
				res = append(res, mc)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsComprehendDocumentClassifier) iamRole() (*mqlAwsIamRole, error) {
	return comprehendIamRole(a.MqlRuntime, convert.ToValue(a.props.DataAccessRoleArn), &a.IamRole)
}

func (a *mqlAwsComprehendDocumentClassifier) inputBucket() (*mqlAwsS3Bucket, error) {
	uri := ""
	if in := a.props.InputDataConfig; in != nil {
		uri = convert.ToValue(in.S3Uri)
		if uri == "" && in.Documents != nil {
			uri = convert.ToValue(in.Documents.S3Uri)
		}
	}
	return s3BucketRefFromUri(a.MqlRuntime, uri, &a.InputBucket)
}

func (a *mqlAwsComprehendDocumentClassifier) outputBucket() (*mqlAwsS3Bucket, error) {
	uri := ""
	if out := a.props.OutputDataConfig; out != nil {
		uri = convert.ToValue(out.S3Uri)
	}
	return s3BucketRefFromUri(a.MqlRuntime, uri, &a.OutputBucket)
}

func (a *mqlAwsComprehendDocumentClassifier) outputKmsKey() (*mqlAwsKmsKey, error) {
	keyId := ""
	if out := a.props.OutputDataConfig; out != nil {
		keyId = convert.ToValue(out.KmsKeyId)
	}
	return comprehendKmsKey(a.MqlRuntime, a.Region.Data, keyId, &a.OutputKmsKey)
}

func (a *mqlAwsComprehendDocumentClassifier) modelKmsKey() (*mqlAwsKmsKey, error) {
	return comprehendKmsKey(a.MqlRuntime, a.Region.Data, convert.ToValue(a.props.ModelKmsKeyId), &a.ModelKmsKey)
}

func (a *mqlAwsComprehendDocumentClassifier) volumeKmsKey() (*mqlAwsKmsKey, error) {
	return comprehendKmsKey(a.MqlRuntime, a.Region.Data, convert.ToValue(a.props.VolumeKmsKeyId), &a.VolumeKmsKey)
}

func (a *mqlAwsComprehendDocumentClassifier) subnets() ([]any, error) {
	subnets, _ := comprehendVpc(a.props.VpcConfig)
	return comprehendSubnets(a.MqlRuntime, a.Region.Data, subnets)
}

func (a *mqlAwsComprehendDocumentClassifier) securityGroups() ([]any, error) {
	_, sgs := comprehendVpc(a.props.VpcConfig)
	return comprehendSecurityGroups(a.MqlRuntime, a.Region.Data, sgs)
}

func (a *mqlAwsComprehendDocumentClassifier) sourceModel() (*mqlAwsComprehendDocumentClassifier, error) {
	return comprehendClassifierByArn(a.MqlRuntime, convert.ToValue(a.props.SourceModelArn), &a.SourceModel)
}

func (a *mqlAwsComprehendDocumentClassifier) flywheel() (*mqlAwsComprehendFlywheel, error) {
	return comprehendFlywheelByArn(a.MqlRuntime, convert.ToValue(a.props.FlywheelArn), &a.Flywheel)
}

func (a *mqlAwsComprehendDocumentClassifier) resourcePolicy() (string, error) {
	return a.policy.document(a.MqlRuntime, a.Region.Data, a.Arn.Data, &a.ResourcePolicy)
}

func (a *mqlAwsComprehendDocumentClassifier) policyStatements() ([]any, error) {
	return a.policy.statements(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

func (a *mqlAwsComprehendDocumentClassifier) hasWildcardPolicy() (bool, error) {
	return resourceIsPublicOrUnknown(a.GetPolicyStatements(), &a.HasWildcardPolicy)
}

// externalAccountPrincipals lists the accounts other than the classifier's own
// that the policy names as principals. A refused read of the policy is an
// error on policyStatements and arrives here as one.
func (a *mqlAwsComprehendDocumentClassifier) externalAccountPrincipals() ([]any, error) {
	return resourceExternalAccountPrincipals(a.GetPolicyStatements(), &a.ExternalAccountPrincipals, a.Arn.Data)
}

func (a *mqlAwsComprehendDocumentClassifier) tags() (map[string]any, error) {
	return comprehendTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// --- Entity recognizers ---

type mqlAwsComprehendEntityRecognizerInternal struct {
	props  comprehendtypes.EntityRecognizerProperties
	policy comprehendPolicyCache
}

func (a *mqlAwsComprehend) entityRecognizers() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return comprehendRegionalList(conn, "entity recognizers", func(region string, svc *comprehend.Client) ([]any, error) {
		res := []any{}
		paginator := comprehend.NewListEntityRecognizersPaginator(svc, &comprehend.ListEntityRecognizersInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, r := range page.EntityRecognizerPropertiesList {
				rArn := convert.ToValue(r.EntityRecognizerArn)
				if rArn == "" {
					continue
				}
				name, _ := parseComprehendModelArn(rArn)
				m := comprehendRecognizerMetrics(r.RecognizerMetadata)
				mqlR, err := CreateResource(a.MqlRuntime, ResourceAwsComprehendEntityRecognizer, map[string]*llx.RawData{
					"__id":                     llx.StringData(rArn),
					"arn":                      llx.StringData(rArn),
					"name":                     llx.StringData(name),
					"versionName":              llx.StringDataPtr(r.VersionName),
					"region":                   llx.StringData(region),
					"status":                   llx.StringData(string(r.Status)),
					"message":                  llx.StringDataPtr(r.Message),
					"languageCode":             llx.StringData(string(r.LanguageCode)),
					"submittedAt":              llx.TimeDataPtr(r.SubmitTime),
					"trainingStartedAt":        llx.TimeDataPtr(r.TrainingStartTime),
					"trainingEndedAt":          llx.TimeDataPtr(r.TrainingEndTime),
					"endedAt":                  llx.TimeDataPtr(r.EndTime),
					"entityTypes":              llx.ArrayData(comprehendRecognizerEntityTypes(r), types.String),
					"numberOfTrainedDocuments": m.numberOfTrainedDocuments,
					"numberOfTestDocuments":    m.numberOfTestDocuments,
					"f1Score":                  m.f1Score,
					"precision":                m.precision,
					"recall":                   m.recall,
				})
				if err != nil {
					return nil, err
				}
				mr := mqlR.(*mqlAwsComprehendEntityRecognizer)
				mr.props = r
				res = append(res, mr)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsComprehendEntityRecognizer) iamRole() (*mqlAwsIamRole, error) {
	return comprehendIamRole(a.MqlRuntime, convert.ToValue(a.props.DataAccessRoleArn), &a.IamRole)
}

func (a *mqlAwsComprehendEntityRecognizer) inputBucket() (*mqlAwsS3Bucket, error) {
	uri := ""
	if in := a.props.InputDataConfig; in != nil && in.Documents != nil {
		uri = convert.ToValue(in.Documents.S3Uri)
	}
	return s3BucketRefFromUri(a.MqlRuntime, uri, &a.InputBucket)
}

func (a *mqlAwsComprehendEntityRecognizer) modelKmsKey() (*mqlAwsKmsKey, error) {
	return comprehendKmsKey(a.MqlRuntime, a.Region.Data, convert.ToValue(a.props.ModelKmsKeyId), &a.ModelKmsKey)
}

func (a *mqlAwsComprehendEntityRecognizer) volumeKmsKey() (*mqlAwsKmsKey, error) {
	return comprehendKmsKey(a.MqlRuntime, a.Region.Data, convert.ToValue(a.props.VolumeKmsKeyId), &a.VolumeKmsKey)
}

func (a *mqlAwsComprehendEntityRecognizer) subnets() ([]any, error) {
	subnets, _ := comprehendVpc(a.props.VpcConfig)
	return comprehendSubnets(a.MqlRuntime, a.Region.Data, subnets)
}

func (a *mqlAwsComprehendEntityRecognizer) securityGroups() ([]any, error) {
	_, sgs := comprehendVpc(a.props.VpcConfig)
	return comprehendSecurityGroups(a.MqlRuntime, a.Region.Data, sgs)
}

func (a *mqlAwsComprehendEntityRecognizer) sourceModel() (*mqlAwsComprehendEntityRecognizer, error) {
	return comprehendRecognizerByArn(a.MqlRuntime, convert.ToValue(a.props.SourceModelArn), &a.SourceModel)
}

func (a *mqlAwsComprehendEntityRecognizer) flywheel() (*mqlAwsComprehendFlywheel, error) {
	return comprehendFlywheelByArn(a.MqlRuntime, convert.ToValue(a.props.FlywheelArn), &a.Flywheel)
}

func (a *mqlAwsComprehendEntityRecognizer) resourcePolicy() (string, error) {
	return a.policy.document(a.MqlRuntime, a.Region.Data, a.Arn.Data, &a.ResourcePolicy)
}

func (a *mqlAwsComprehendEntityRecognizer) policyStatements() ([]any, error) {
	return a.policy.statements(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

func (a *mqlAwsComprehendEntityRecognizer) hasWildcardPolicy() (bool, error) {
	return resourceIsPublicOrUnknown(a.GetPolicyStatements(), &a.HasWildcardPolicy)
}

// externalAccountPrincipals lists the accounts other than the recognizer's own
// that the policy names as principals. A refused read of the policy is an
// error on policyStatements and arrives here as one.
func (a *mqlAwsComprehendEntityRecognizer) externalAccountPrincipals() ([]any, error) {
	return resourceExternalAccountPrincipals(a.GetPolicyStatements(), &a.ExternalAccountPrincipals, a.Arn.Data)
}

func (a *mqlAwsComprehendEntityRecognizer) tags() (map[string]any, error) {
	return comprehendTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// --- Flywheels ---

type mqlAwsComprehendFlywheelInternal struct {
	cacheActiveModelArn string
	fetchLock           sync.Mutex
	fetched             atomic.Bool
	detail              *comprehendtypes.FlywheelProperties
}

func (a *mqlAwsComprehend) flywheels() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return comprehendRegionalList(conn, "flywheels", func(region string, svc *comprehend.Client) ([]any, error) {
		res := []any{}
		paginator := comprehend.NewListFlywheelsPaginator(svc, &comprehend.ListFlywheelsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(context.Background())
			if err != nil {
				return nil, err
			}
			for _, f := range page.FlywheelSummaryList {
				fArn := convert.ToValue(f.FlywheelArn)
				if fArn == "" {
					continue
				}
				mqlF, err := CreateResource(a.MqlRuntime, ResourceAwsComprehendFlywheel, map[string]*llx.RawData{
					"__id":              llx.StringData(fArn),
					"arn":               llx.StringData(fArn),
					"name":              llx.StringData(comprehendResourceName(fArn)),
					"region":            llx.StringData(region),
					"status":            llx.StringData(string(f.Status)),
					"message":           llx.StringDataPtr(f.Message),
					"modelType":         llx.StringData(string(f.ModelType)),
					"dataLakeS3Uri":     llx.StringDataPtr(f.DataLakeS3Uri),
					"latestIterationId": llx.StringDataPtr(f.LatestFlywheelIteration),
					"createdAt":         llx.TimeDataPtr(f.CreationTime),
					"updatedAt":         llx.TimeDataPtr(f.LastModifiedTime),
				})
				if err != nil {
					return nil, err
				}
				mf := mqlF.(*mqlAwsComprehendFlywheel)
				mf.cacheActiveModelArn = convert.ToValue(f.ActiveModelArn)
				res = append(res, mf)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsComprehendFlywheel) fetchDetail() (*comprehendtypes.FlywheelProperties, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	fArn := a.Arn.Data
	out, err := conn.Comprehend(a.Region.Data).DescribeFlywheel(context.Background(), &comprehend.DescribeFlywheelInput{FlywheelArn: &fArn})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("comprehend:DescribeFlywheel"))
		}
		return nil, err
	}
	if out.FlywheelProperties == nil {
		return nil, fmt.Errorf("aws.comprehend.flywheel %q returned no properties", fArn)
	}
	a.detail = out.FlywheelProperties
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsComprehendFlywheel) dataLakeBucket() (*mqlAwsS3Bucket, error) {
	return s3BucketRefFromUri(a.MqlRuntime, a.DataLakeS3Uri.Data, &a.DataLakeBucket)
}

func (a *mqlAwsComprehendFlywheel) activeDocumentClassifier() (*mqlAwsComprehendDocumentClassifier, error) {
	return comprehendClassifierByArn(a.MqlRuntime, a.cacheActiveModelArn, &a.ActiveDocumentClassifier)
}

func (a *mqlAwsComprehendFlywheel) activeEntityRecognizer() (*mqlAwsComprehendEntityRecognizer, error) {
	return comprehendRecognizerByArn(a.MqlRuntime, a.cacheActiveModelArn, &a.ActiveEntityRecognizer)
}

func (a *mqlAwsComprehendFlywheel) iamRole() (*mqlAwsIamRole, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return comprehendIamRole(a.MqlRuntime, convert.ToValue(d.DataAccessRoleArn), &a.IamRole)
}

func (a *mqlAwsComprehendFlywheel) security() (comprehendDataSecurity, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return comprehendDataSecurity{}, err
	}
	return decodeComprehendDataSecurity(d.DataSecurityConfig), nil
}

func (a *mqlAwsComprehendFlywheel) dataLakeKmsKey() (*mqlAwsKmsKey, error) {
	s, err := a.security()
	if err != nil {
		return nil, err
	}
	return comprehendKmsKey(a.MqlRuntime, a.Region.Data, s.dataLakeKmsKeyId, &a.DataLakeKmsKey)
}

func (a *mqlAwsComprehendFlywheel) modelKmsKey() (*mqlAwsKmsKey, error) {
	s, err := a.security()
	if err != nil {
		return nil, err
	}
	return comprehendKmsKey(a.MqlRuntime, a.Region.Data, s.modelKmsKeyId, &a.ModelKmsKey)
}

func (a *mqlAwsComprehendFlywheel) volumeKmsKey() (*mqlAwsKmsKey, error) {
	s, err := a.security()
	if err != nil {
		return nil, err
	}
	return comprehendKmsKey(a.MqlRuntime, a.Region.Data, s.volumeKmsKeyId, &a.VolumeKmsKey)
}

func (a *mqlAwsComprehendFlywheel) subnets() ([]any, error) {
	s, err := a.security()
	if err != nil {
		return nil, err
	}
	return comprehendSubnets(a.MqlRuntime, a.Region.Data, s.subnetIds)
}

func (a *mqlAwsComprehendFlywheel) securityGroups() ([]any, error) {
	s, err := a.security()
	if err != nil {
		return nil, err
	}
	return comprehendSecurityGroups(a.MqlRuntime, a.Region.Data, s.securityGroupIds)
}

func (a *mqlAwsComprehendFlywheel) task() (comprehendTask, error) {
	d, err := a.fetchDetail()
	if err != nil {
		return comprehendTask{}, err
	}
	return decodeComprehendTask(d.TaskConfig), nil
}

func (a *mqlAwsComprehendFlywheel) languageCode() (string, error) {
	t, err := a.task()
	if err != nil {
		return "", err
	}
	return t.languageCode, nil
}

func (a *mqlAwsComprehendFlywheel) labels() ([]any, error) {
	t, err := a.task()
	if err != nil {
		return nil, err
	}
	return t.labels, nil
}

func (a *mqlAwsComprehendFlywheel) entityTypes() ([]any, error) {
	t, err := a.task()
	if err != nil {
		return nil, err
	}
	return t.entityTypes, nil
}

func (a *mqlAwsComprehendFlywheel) datasets() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	fArn := a.Arn.Data
	res := []any{}
	paginator := comprehend.NewListDatasetsPaginator(conn.Comprehend(a.Region.Data), &comprehend.ListDatasetsInput{FlywheelArn: &fArn})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("comprehend:ListDatasets"))
			}
			return nil, err
		}
		for _, d := range page.DatasetPropertiesList {
			dArn := convert.ToValue(d.DatasetArn)
			if dArn == "" {
				continue
			}
			mqlD, err := CreateResource(a.MqlRuntime, ResourceAwsComprehendFlywheelDataset, map[string]*llx.RawData{
				"__id":              llx.StringData(dArn),
				"arn":               llx.StringData(dArn),
				"name":              llx.StringDataPtr(d.DatasetName),
				"type":              llx.StringData(string(d.DatasetType)),
				"status":            llx.StringData(string(d.Status)),
				"message":           llx.StringDataPtr(d.Message),
				"description":       llx.StringDataPtr(d.Description),
				"s3Uri":             llx.StringDataPtr(d.DatasetS3Uri),
				"numberOfDocuments": llx.IntDataPtr(d.NumberOfDocuments),
				"createdAt":         llx.TimeDataPtr(d.CreationTime),
				"endedAt":           llx.TimeDataPtr(d.EndTime),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlD)
		}
	}
	return res, nil
}

func (a *mqlAwsComprehendFlywheel) iterations() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	fArn := a.Arn.Data
	res := []any{}
	paginator := comprehend.NewListFlywheelIterationHistoryPaginator(conn.Comprehend(a.Region.Data), &comprehend.ListFlywheelIterationHistoryInput{FlywheelArn: &fArn})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("comprehend:ListFlywheelIterationHistory"))
			}
			return nil, err
		}
		for _, it := range page.FlywheelIterationPropertiesList {
			id := convert.ToValue(it.FlywheelIterationId)
			if id == "" {
				continue
			}
			mqlIt, err := CreateResource(a.MqlRuntime, ResourceAwsComprehendFlywheelIteration, map[string]*llx.RawData{
				"__id":                  llx.StringData(fArn + "/iteration/" + id),
				"id":                    llx.StringData(id),
				"status":                llx.StringData(string(it.Status)),
				"message":               llx.StringDataPtr(it.Message),
				"createdAt":             llx.TimeDataPtr(it.CreationTime),
				"endedAt":               llx.TimeDataPtr(it.EndTime),
				"trainedModelF1Score":   comprehendFlywheelF1(it.TrainedModelMetrics),
				"evaluatedModelF1Score": comprehendFlywheelF1(it.EvaluatedModelMetrics),
			})
			if err != nil {
				return nil, err
			}
			mi := mqlIt.(*mqlAwsComprehendFlywheelIteration)
			mi.cacheTrainedModelArn = convert.ToValue(it.TrainedModelArn)
			mi.cacheEvaluatedModelArn = convert.ToValue(it.EvaluatedModelArn)
			res = append(res, mi)
		}
	}
	return res, nil
}

type mqlAwsComprehendFlywheelIterationInternal struct {
	cacheTrainedModelArn   string
	cacheEvaluatedModelArn string
}

func (a *mqlAwsComprehendFlywheelIteration) trainedDocumentClassifier() (*mqlAwsComprehendDocumentClassifier, error) {
	return comprehendClassifierByArn(a.MqlRuntime, a.cacheTrainedModelArn, &a.TrainedDocumentClassifier)
}

func (a *mqlAwsComprehendFlywheelIteration) trainedEntityRecognizer() (*mqlAwsComprehendEntityRecognizer, error) {
	return comprehendRecognizerByArn(a.MqlRuntime, a.cacheTrainedModelArn, &a.TrainedEntityRecognizer)
}

func (a *mqlAwsComprehendFlywheelIteration) evaluatedDocumentClassifier() (*mqlAwsComprehendDocumentClassifier, error) {
	return comprehendClassifierByArn(a.MqlRuntime, a.cacheEvaluatedModelArn, &a.EvaluatedDocumentClassifier)
}

func (a *mqlAwsComprehendFlywheelIteration) evaluatedEntityRecognizer() (*mqlAwsComprehendEntityRecognizer, error) {
	return comprehendRecognizerByArn(a.MqlRuntime, a.cacheEvaluatedModelArn, &a.EvaluatedEntityRecognizer)
}

func (a *mqlAwsComprehendFlywheel) tags() (map[string]any, error) {
	return comprehendTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// --- Analysis jobs ---

// comprehendJob holds the fields every asynchronous analysis job shares.
type comprehendJob struct {
	jobType        string
	arn            string
	id             string
	name           string
	status         string
	message        string
	languageCode   string
	submittedAt    *time.Time
	endedAt        *time.Time
	inputS3Uri     string
	inputFormat    string
	outputS3Uri    string
	outputKmsKeyId string
	volumeKmsKeyId string
	roleArn        string
	vpc            *comprehendtypes.VpcConfig
	classifierArn  string
	recognizerArn  string
	flywheelArn    string
	piiMode        string
}

type mqlAwsComprehendAnalysisJobInternal struct {
	job comprehendJob
}

func comprehendJobIO(in *comprehendtypes.InputDataConfig, out *comprehendtypes.OutputDataConfig, j *comprehendJob) {
	if in != nil {
		j.inputS3Uri = convert.ToValue(in.S3Uri)
		j.inputFormat = string(in.InputFormat)
	}
	if out != nil {
		j.outputS3Uri = convert.ToValue(out.S3Uri)
		j.outputKmsKeyId = convert.ToValue(out.KmsKeyId)
	}
}

func (a *mqlAwsComprehend) analysisJobs() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return comprehendRegionalList(conn, "analysis jobs", func(region string, svc *comprehend.Client) ([]any, error) {
		jobs, err := listComprehendJobs(context.Background(), svc)
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(jobs))
		for _, j := range jobs {
			if j.arn == "" {
				continue
			}
			mqlJob, err := CreateResource(a.MqlRuntime, ResourceAwsComprehendAnalysisJob, map[string]*llx.RawData{
				"__id":         llx.StringData(j.arn),
				"arn":          llx.StringData(j.arn),
				"id":           llx.StringData(j.id),
				"name":         llx.StringData(j.name),
				"region":       llx.StringData(region),
				"jobType":      llx.StringData(j.jobType),
				"status":       llx.StringData(j.status),
				"message":      llx.StringData(j.message),
				"languageCode": llx.StringData(j.languageCode),
				"submittedAt":  llx.TimeDataPtr(j.submittedAt),
				"endedAt":      llx.TimeDataPtr(j.endedAt),
				"inputS3Uri":   llx.StringData(j.inputS3Uri),
				"inputFormat":  llx.StringData(j.inputFormat),
				"outputS3Uri":  llx.StringData(j.outputS3Uri),
				"piiMode":      llx.StringData(j.piiMode),
			})
			if err != nil {
				return nil, err
			}
			mj := mqlJob.(*mqlAwsComprehendAnalysisJob)
			mj.job = j
			res = append(res, mj)
		}
		return res, nil
	})
}

// listComprehendJobs reads every kind of asynchronous analysis job in a region.
func listComprehendJobs(ctx context.Context, svc *comprehend.Client) ([]comprehendJob, error) {
	res := []comprehendJob{}

	p1 := comprehend.NewListDocumentClassificationJobsPaginator(svc, &comprehend.ListDocumentClassificationJobsInput{})
	for p1.HasMorePages() {
		page, err := p1.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range page.DocumentClassificationJobPropertiesList {
			j := comprehendJob{jobType: "DOCUMENT_CLASSIFICATION", arn: convert.ToValue(p.JobArn), id: convert.ToValue(p.JobId), name: convert.ToValue(p.JobName),
				status: string(p.JobStatus), message: convert.ToValue(p.Message), submittedAt: p.SubmitTime, endedAt: p.EndTime,
				volumeKmsKeyId: convert.ToValue(p.VolumeKmsKeyId), roleArn: convert.ToValue(p.DataAccessRoleArn), vpc: p.VpcConfig,
				classifierArn: convert.ToValue(p.DocumentClassifierArn), flywheelArn: convert.ToValue(p.FlywheelArn)}
			comprehendJobIO(p.InputDataConfig, p.OutputDataConfig, &j)
			res = append(res, j)
		}
	}

	p2 := comprehend.NewListDominantLanguageDetectionJobsPaginator(svc, &comprehend.ListDominantLanguageDetectionJobsInput{})
	for p2.HasMorePages() {
		page, err := p2.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range page.DominantLanguageDetectionJobPropertiesList {
			j := comprehendJob{jobType: "DOMINANT_LANGUAGE", arn: convert.ToValue(p.JobArn), id: convert.ToValue(p.JobId), name: convert.ToValue(p.JobName),
				status: string(p.JobStatus), message: convert.ToValue(p.Message), submittedAt: p.SubmitTime, endedAt: p.EndTime,
				volumeKmsKeyId: convert.ToValue(p.VolumeKmsKeyId), roleArn: convert.ToValue(p.DataAccessRoleArn), vpc: p.VpcConfig}
			comprehendJobIO(p.InputDataConfig, p.OutputDataConfig, &j)
			res = append(res, j)
		}
	}

	p3 := comprehend.NewListEntitiesDetectionJobsPaginator(svc, &comprehend.ListEntitiesDetectionJobsInput{})
	for p3.HasMorePages() {
		page, err := p3.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range page.EntitiesDetectionJobPropertiesList {
			j := comprehendJob{jobType: "ENTITIES", arn: convert.ToValue(p.JobArn), id: convert.ToValue(p.JobId), name: convert.ToValue(p.JobName),
				status: string(p.JobStatus), message: convert.ToValue(p.Message), languageCode: string(p.LanguageCode), submittedAt: p.SubmitTime, endedAt: p.EndTime,
				volumeKmsKeyId: convert.ToValue(p.VolumeKmsKeyId), roleArn: convert.ToValue(p.DataAccessRoleArn), vpc: p.VpcConfig,
				recognizerArn: convert.ToValue(p.EntityRecognizerArn), flywheelArn: convert.ToValue(p.FlywheelArn)}
			comprehendJobIO(p.InputDataConfig, p.OutputDataConfig, &j)
			res = append(res, j)
		}
	}

	p4 := comprehend.NewListEventsDetectionJobsPaginator(svc, &comprehend.ListEventsDetectionJobsInput{})
	for p4.HasMorePages() {
		page, err := p4.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range page.EventsDetectionJobPropertiesList {
			j := comprehendJob{jobType: "EVENTS", arn: convert.ToValue(p.JobArn), id: convert.ToValue(p.JobId), name: convert.ToValue(p.JobName),
				status: string(p.JobStatus), message: convert.ToValue(p.Message), languageCode: string(p.LanguageCode), submittedAt: p.SubmitTime, endedAt: p.EndTime,
				roleArn: convert.ToValue(p.DataAccessRoleArn)}
			comprehendJobIO(p.InputDataConfig, p.OutputDataConfig, &j)
			res = append(res, j)
		}
	}

	p5 := comprehend.NewListKeyPhrasesDetectionJobsPaginator(svc, &comprehend.ListKeyPhrasesDetectionJobsInput{})
	for p5.HasMorePages() {
		page, err := p5.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range page.KeyPhrasesDetectionJobPropertiesList {
			j := comprehendJob{jobType: "KEY_PHRASES", arn: convert.ToValue(p.JobArn), id: convert.ToValue(p.JobId), name: convert.ToValue(p.JobName),
				status: string(p.JobStatus), message: convert.ToValue(p.Message), languageCode: string(p.LanguageCode), submittedAt: p.SubmitTime, endedAt: p.EndTime,
				volumeKmsKeyId: convert.ToValue(p.VolumeKmsKeyId), roleArn: convert.ToValue(p.DataAccessRoleArn), vpc: p.VpcConfig}
			comprehendJobIO(p.InputDataConfig, p.OutputDataConfig, &j)
			res = append(res, j)
		}
	}

	p6 := comprehend.NewListPiiEntitiesDetectionJobsPaginator(svc, &comprehend.ListPiiEntitiesDetectionJobsInput{})
	for p6.HasMorePages() {
		page, err := p6.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range page.PiiEntitiesDetectionJobPropertiesList {
			j := comprehendJob{jobType: "PII_ENTITIES", arn: convert.ToValue(p.JobArn), id: convert.ToValue(p.JobId), name: convert.ToValue(p.JobName),
				status: string(p.JobStatus), message: convert.ToValue(p.Message), languageCode: string(p.LanguageCode), submittedAt: p.SubmitTime, endedAt: p.EndTime,
				roleArn: convert.ToValue(p.DataAccessRoleArn), piiMode: string(p.Mode)}
			comprehendJobIO(p.InputDataConfig, nil, &j)
			if p.OutputDataConfig != nil {
				j.outputS3Uri = convert.ToValue(p.OutputDataConfig.S3Uri)
				j.outputKmsKeyId = convert.ToValue(p.OutputDataConfig.KmsKeyId)
			}
			res = append(res, j)
		}
	}

	p7 := comprehend.NewListSentimentDetectionJobsPaginator(svc, &comprehend.ListSentimentDetectionJobsInput{})
	for p7.HasMorePages() {
		page, err := p7.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range page.SentimentDetectionJobPropertiesList {
			j := comprehendJob{jobType: "SENTIMENT", arn: convert.ToValue(p.JobArn), id: convert.ToValue(p.JobId), name: convert.ToValue(p.JobName),
				status: string(p.JobStatus), message: convert.ToValue(p.Message), languageCode: string(p.LanguageCode), submittedAt: p.SubmitTime, endedAt: p.EndTime,
				volumeKmsKeyId: convert.ToValue(p.VolumeKmsKeyId), roleArn: convert.ToValue(p.DataAccessRoleArn), vpc: p.VpcConfig}
			comprehendJobIO(p.InputDataConfig, p.OutputDataConfig, &j)
			res = append(res, j)
		}
	}

	p8 := comprehend.NewListTargetedSentimentDetectionJobsPaginator(svc, &comprehend.ListTargetedSentimentDetectionJobsInput{})
	for p8.HasMorePages() {
		page, err := p8.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range page.TargetedSentimentDetectionJobPropertiesList {
			j := comprehendJob{jobType: "TARGETED_SENTIMENT", arn: convert.ToValue(p.JobArn), id: convert.ToValue(p.JobId), name: convert.ToValue(p.JobName),
				status: string(p.JobStatus), message: convert.ToValue(p.Message), languageCode: string(p.LanguageCode), submittedAt: p.SubmitTime, endedAt: p.EndTime,
				volumeKmsKeyId: convert.ToValue(p.VolumeKmsKeyId), roleArn: convert.ToValue(p.DataAccessRoleArn), vpc: p.VpcConfig}
			comprehendJobIO(p.InputDataConfig, p.OutputDataConfig, &j)
			res = append(res, j)
		}
	}

	p9 := comprehend.NewListTopicsDetectionJobsPaginator(svc, &comprehend.ListTopicsDetectionJobsInput{})
	for p9.HasMorePages() {
		page, err := p9.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, p := range page.TopicsDetectionJobPropertiesList {
			j := comprehendJob{jobType: "TOPICS", arn: convert.ToValue(p.JobArn), id: convert.ToValue(p.JobId), name: convert.ToValue(p.JobName),
				status: string(p.JobStatus), message: convert.ToValue(p.Message), submittedAt: p.SubmitTime, endedAt: p.EndTime,
				volumeKmsKeyId: convert.ToValue(p.VolumeKmsKeyId), roleArn: convert.ToValue(p.DataAccessRoleArn), vpc: p.VpcConfig}
			comprehendJobIO(p.InputDataConfig, p.OutputDataConfig, &j)
			res = append(res, j)
		}
	}
	return res, nil
}

func (a *mqlAwsComprehendAnalysisJob) iamRole() (*mqlAwsIamRole, error) {
	return comprehendIamRole(a.MqlRuntime, a.job.roleArn, &a.IamRole)
}

func (a *mqlAwsComprehendAnalysisJob) inputBucket() (*mqlAwsS3Bucket, error) {
	return s3BucketRefFromUri(a.MqlRuntime, a.job.inputS3Uri, &a.InputBucket)
}

func (a *mqlAwsComprehendAnalysisJob) outputBucket() (*mqlAwsS3Bucket, error) {
	return s3BucketRefFromUri(a.MqlRuntime, a.job.outputS3Uri, &a.OutputBucket)
}

func (a *mqlAwsComprehendAnalysisJob) outputKmsKey() (*mqlAwsKmsKey, error) {
	return comprehendKmsKey(a.MqlRuntime, a.Region.Data, a.job.outputKmsKeyId, &a.OutputKmsKey)
}

func (a *mqlAwsComprehendAnalysisJob) volumeKmsKey() (*mqlAwsKmsKey, error) {
	return comprehendKmsKey(a.MqlRuntime, a.Region.Data, a.job.volumeKmsKeyId, &a.VolumeKmsKey)
}

func (a *mqlAwsComprehendAnalysisJob) subnets() ([]any, error) {
	subnets, _ := comprehendVpc(a.job.vpc)
	return comprehendSubnets(a.MqlRuntime, a.Region.Data, subnets)
}

func (a *mqlAwsComprehendAnalysisJob) securityGroups() ([]any, error) {
	_, sgs := comprehendVpc(a.job.vpc)
	return comprehendSecurityGroups(a.MqlRuntime, a.Region.Data, sgs)
}

func (a *mqlAwsComprehendAnalysisJob) documentClassifier() (*mqlAwsComprehendDocumentClassifier, error) {
	return comprehendClassifierByArn(a.MqlRuntime, a.job.classifierArn, &a.DocumentClassifier)
}

func (a *mqlAwsComprehendAnalysisJob) entityRecognizer() (*mqlAwsComprehendEntityRecognizer, error) {
	return comprehendRecognizerByArn(a.MqlRuntime, a.job.recognizerArn, &a.EntityRecognizer)
}

func (a *mqlAwsComprehendAnalysisJob) flywheel() (*mqlAwsComprehendFlywheel, error) {
	return comprehendFlywheelByArn(a.MqlRuntime, a.job.flywheelArn, &a.Flywheel)
}

func (a *mqlAwsComprehendAnalysisJob) tags() (map[string]any, error) {
	return comprehendTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
}

// --- Shared helpers ---

func comprehendRoot(runtime *plugin.Runtime) (*mqlAwsComprehend, error) {
	obj, err := CreateResource(runtime, ResourceAwsComprehend, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return obj.(*mqlAwsComprehend), nil
}

// comprehendClassifierByArn resolves a model ARN against the account's
// document classifiers, marking the field null when the ARN names another
// kind of model or a classifier outside the account.
func comprehendClassifierByArn(runtime *plugin.Runtime, modelArn string, field *plugin.TValue[*mqlAwsComprehendDocumentClassifier]) (*mqlAwsComprehendDocumentClassifier, error) {
	if comprehendModelKind(modelArn) != "document-classifier" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := comprehendRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := root.GetDocumentClassifiers()
	if list.Error != nil {
		return nil, list.Error
	}
	for _, raw := range list.Data {
		if c, ok := raw.(*mqlAwsComprehendDocumentClassifier); ok && c.Arn.Data == modelArn {
			return c, nil
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func comprehendRecognizerByArn(runtime *plugin.Runtime, modelArn string, field *plugin.TValue[*mqlAwsComprehendEntityRecognizer]) (*mqlAwsComprehendEntityRecognizer, error) {
	if comprehendModelKind(modelArn) != "entity-recognizer" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := comprehendRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := root.GetEntityRecognizers()
	if list.Error != nil {
		return nil, list.Error
	}
	for _, raw := range list.Data {
		if r, ok := raw.(*mqlAwsComprehendEntityRecognizer); ok && r.Arn.Data == modelArn {
			return r, nil
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func comprehendFlywheelByArn(runtime *plugin.Runtime, flywheelArn string, field *plugin.TValue[*mqlAwsComprehendFlywheel]) (*mqlAwsComprehendFlywheel, error) {
	if flywheelArn == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := comprehendRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := root.GetFlywheels()
	if list.Error != nil {
		return nil, list.Error
	}
	for _, raw := range list.Data {
		if f, ok := raw.(*mqlAwsComprehendFlywheel); ok && f.Arn.Data == flywheelArn {
			return f, nil
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func comprehendIamRole(runtime *plugin.Runtime, roleArn string, field *plugin.TValue[*mqlAwsIamRole]) (*mqlAwsIamRole, error) {
	if roleArn == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsIamRole, map[string]*llx.RawData{"arn": llx.StringData(roleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

// comprehendKmsKey resolves a KMS key reference, which Comprehend echoes as a
// key ID, key ARN, alias name, or alias ARN, depending on what was set.
func comprehendKmsKey(runtime *plugin.Runtime, region, keyId string, field *plugin.TValue[*mqlAwsKmsKey]) (*mqlAwsKmsKey, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	keyArn := comprehendKmsKeyArn(keyId, region, conn.AccountId())
	if keyArn == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsKmsKey, map[string]*llx.RawData{"arn": llx.StringData(keyArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

// comprehendKmsKeyArn turns a key ID into a key ARN. Aliases are not
// resolved and yield no key.
func comprehendKmsKeyArn(keyId, region, account string) string {
	switch {
	case keyId == "":
		return ""
	case strings.HasPrefix(keyId, "arn:"):
		if strings.Contains(keyId, ":alias/") {
			return ""
		}
		return keyId
	case strings.HasPrefix(keyId, "alias/"):
		return ""
	}
	return fmt.Sprintf("arn:aws:kms:%s:%s:key/%s", region, account, keyId)
}

func comprehendSubnets(runtime *plugin.Runtime, region string, ids []string) ([]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	res := []any{}
	for _, id := range ids {
		if id == "" {
			continue
		}
		r, err := NewResource(runtime, ResourceAwsVpcSubnet, map[string]*llx.RawData{
			"arn": llx.StringData(fmt.Sprintf(subnetArnPattern, region, conn.AccountId(), id)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func comprehendSecurityGroups(runtime *plugin.Runtime, region string, ids []string) ([]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	res := []any{}
	for _, id := range ids {
		if id == "" {
			continue
		}
		r, err := NewResource(runtime, ResourceAwsEc2Securitygroup, map[string]*llx.RawData{
			"arn": llx.StringData(NewSecurityGroupArn(region, conn.AccountId(), id)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func comprehendTags(runtime *plugin.Runtime, region, resourceArn string) (map[string]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.Comprehend(region).ListTagsForResource(context.Background(), &comprehend.ListTagsForResourceInput{ResourceArn: &resourceArn})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("comprehend:ListTagsForResource"))
		}
		return nil, err
	}
	res := map[string]any{}
	for _, t := range out.Tags {
		res[convert.ToValue(t.Key)] = convert.ToValue(t.Value)
	}
	return res, nil
}

// comprehendPolicyCache reads a custom model's resource-based policy once.
type comprehendPolicyCache struct {
	lock    sync.Mutex
	fetched atomic.Bool
	text    string
	absent  bool
	err     error
}

func (c *comprehendPolicyCache) load(runtime *plugin.Runtime, region, resourceArn string) error {
	if c.fetched.Load() {
		return c.err
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.fetched.Load() {
		return c.err
	}
	defer c.fetched.Store(true)
	conn := runtime.Connection.(*connection.AwsConnection)
	out, err := conn.Comprehend(region).DescribeResourcePolicy(context.Background(), &comprehend.DescribeResourcePolicyInput{ResourceArn: &resourceArn})
	if err != nil {
		switch {
		case isComprehendPolicyAbsent(err):
			c.absent = true
			return nil
		case Is400AccessDeniedError(err):
			c.err = llx.Forbidden(err, llx.WithPermissions("comprehend:DescribeResourcePolicy"))
		default:
			c.err = err
		}
		return c.err
	}
	c.text = convert.ToValue(out.ResourcePolicy)
	if strings.TrimSpace(c.text) == "" {
		c.absent = true
	}
	return nil
}

func (c *comprehendPolicyCache) document(runtime *plugin.Runtime, region, resourceArn string, field *plugin.TValue[string]) (string, error) {
	if err := c.load(runtime, region, resourceArn); err != nil {
		return "", err
	}
	if c.absent {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return c.text, nil
}

func (c *comprehendPolicyCache) statements(runtime *plugin.Runtime, region, resourceArn string) ([]any, error) {
	if err := c.load(runtime, region, resourceArn); err != nil {
		return nil, err
	}
	if c.absent {
		return []any{}, nil
	}
	return newPolicyStatementResources(runtime, resourceArn, c.text)
}

// isComprehendUnsupportedInRegion reports the answers Comprehend gives in a
// region where the account may not use it (NotAuthorizedException, HTTP 401)
// or where the operation does not exist (InvalidRequestException with reason
// UNSUPPORTED_OPERATION, which flywheels answer in some regions).
func isComprehendUnsupportedInRegion(err error) bool {
	if e, ok := errors.AsType[*comprehendtypes.InvalidRequestException](err); ok {
		return e.Reason == "UNSUPPORTED_OPERATION" || strings.HasPrefix(e.ErrorMessage(), "UNSUPPORTED_OPERATION")
	}
	if apiErr, ok := errors.AsType[smithy.APIError](err); ok {
		return apiErr.ErrorCode() == "NotAuthorizedException"
	}
	return false
}

// isComprehendPolicyAbsent reports the answer Comprehend gives for a model
// without a resource-based policy.
func isComprehendPolicyAbsent(err error) bool {
	_, ok := errors.AsType[*comprehendtypes.ResourceNotFoundException](err)
	return ok
}

// comprehendModelKind returns the resource type of a Comprehend model ARN:
// document-classifier or entity-recognizer. Empty for anything else.
func comprehendModelKind(modelArn string) string {
	parsed, err := arn.Parse(modelArn)
	if err != nil || parsed.Service != "comprehend" {
		return ""
	}
	kind, _, _ := strings.Cut(parsed.Resource, "/")
	switch kind {
	case "document-classifier", "entity-recognizer":
		return kind
	}
	return ""
}

// parseComprehendModelArn splits a model ARN of the form
// <type>/<name>[/version/<version>] into its name and version.
func parseComprehendModelArn(modelArn string) (name, version string) {
	parsed, err := arn.Parse(modelArn)
	if err != nil {
		return "", ""
	}
	parts := strings.Split(parsed.Resource, "/")
	if len(parts) >= 2 {
		name = parts[1]
	}
	if len(parts) >= 4 && parts[2] == "version" {
		version = parts[3]
	}
	return name, version
}

// comprehendResourceName returns the name in an ARN of the form <type>/<name>.
func comprehendResourceName(resourceArn string) string {
	name, _ := parseComprehendModelArn(resourceArn)
	return name
}

func comprehendVpc(v *comprehendtypes.VpcConfig) (subnets, securityGroups []string) {
	if v == nil {
		return nil, nil
	}
	return v.Subnets, v.SecurityGroupIds
}

type comprehendDataSecurity struct {
	dataLakeKmsKeyId string
	modelKmsKeyId    string
	volumeKmsKeyId   string
	subnetIds        []string
	securityGroupIds []string
}

func decodeComprehendDataSecurity(c *comprehendtypes.DataSecurityConfig) comprehendDataSecurity {
	if c == nil {
		return comprehendDataSecurity{}
	}
	subnets, sgs := comprehendVpc(c.VpcConfig)
	return comprehendDataSecurity{
		dataLakeKmsKeyId: convert.ToValue(c.DataLakeKmsKeyId),
		modelKmsKeyId:    convert.ToValue(c.ModelKmsKeyId),
		volumeKmsKeyId:   convert.ToValue(c.VolumeKmsKeyId),
		subnetIds:        subnets,
		securityGroupIds: sgs,
	}
}

type comprehendTask struct {
	languageCode string
	labels       []any
	entityTypes  []any
}

func decodeComprehendTask(t *comprehendtypes.TaskConfig) comprehendTask {
	res := comprehendTask{labels: []any{}, entityTypes: []any{}}
	if t == nil {
		return res
	}
	res.languageCode = string(t.LanguageCode)
	if t.DocumentClassificationConfig != nil {
		for _, l := range t.DocumentClassificationConfig.Labels {
			res.labels = append(res.labels, l)
		}
	}
	if t.EntityRecognitionConfig != nil {
		for _, e := range t.EntityRecognitionConfig.EntityTypes {
			if v := convert.ToValue(e.Type); v != "" {
				res.entityTypes = append(res.entityTypes, v)
			}
		}
	}
	return res
}

type comprehendMetrics struct {
	numberOfLabels           *llx.RawData
	numberOfTrainedDocuments *llx.RawData
	numberOfTestDocuments    *llx.RawData
	accuracy                 *llx.RawData
	f1Score                  *llx.RawData
	precision                *llx.RawData
	recall                   *llx.RawData
}

func comprehendInt(v *int32) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	return llx.IntData(int64(*v))
}

func comprehendFloat(v *float64) *llx.RawData {
	if v == nil {
		return llx.NilData
	}
	return llx.FloatData(*v)
}

// comprehendClassifierMetrics reads a classifier's training metadata. Values
// are null until training has finished.
func comprehendClassifierMetrics(m *comprehendtypes.ClassifierMetadata) comprehendMetrics {
	res := comprehendMetrics{llx.NilData, llx.NilData, llx.NilData, llx.NilData, llx.NilData, llx.NilData, llx.NilData}
	if m == nil {
		return res
	}
	res.numberOfLabels = comprehendInt(m.NumberOfLabels)
	res.numberOfTrainedDocuments = comprehendInt(m.NumberOfTrainedDocuments)
	res.numberOfTestDocuments = comprehendInt(m.NumberOfTestDocuments)
	if e := m.EvaluationMetrics; e != nil {
		res.accuracy = comprehendFloat(e.Accuracy)
		res.f1Score = comprehendFloat(e.F1Score)
		res.precision = comprehendFloat(e.Precision)
		res.recall = comprehendFloat(e.Recall)
	}
	return res
}

func comprehendRecognizerMetrics(m *comprehendtypes.EntityRecognizerMetadata) comprehendMetrics {
	res := comprehendMetrics{llx.NilData, llx.NilData, llx.NilData, llx.NilData, llx.NilData, llx.NilData, llx.NilData}
	if m == nil {
		return res
	}
	res.numberOfTrainedDocuments = comprehendInt(m.NumberOfTrainedDocuments)
	res.numberOfTestDocuments = comprehendInt(m.NumberOfTestDocuments)
	if e := m.EvaluationMetrics; e != nil {
		res.f1Score = comprehendFloat(e.F1Score)
		res.precision = comprehendFloat(e.Precision)
		res.recall = comprehendFloat(e.Recall)
	}
	return res
}

// comprehendRecognizerEntityTypes lists the entity types a recognizer finds,
// from its trained metadata, or from its training input before training ends.
func comprehendRecognizerEntityTypes(r comprehendtypes.EntityRecognizerProperties) []any {
	res := []any{}
	if r.RecognizerMetadata != nil && len(r.RecognizerMetadata.EntityTypes) > 0 {
		for _, e := range r.RecognizerMetadata.EntityTypes {
			if v := convert.ToValue(e.Type); v != "" {
				res = append(res, v)
			}
		}
		return res
	}
	if r.InputDataConfig != nil {
		for _, e := range r.InputDataConfig.EntityTypes {
			if v := convert.ToValue(e.Type); v != "" {
				res = append(res, v)
			}
		}
	}
	return res
}

func comprehendFlywheelF1(m *comprehendtypes.FlywheelModelEvaluationMetrics) *llx.RawData {
	if m == nil {
		return llx.NilData
	}
	return comprehendFloat(m.AverageF1Score)
}
