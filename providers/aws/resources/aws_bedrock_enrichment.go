// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/bedrock"
	bedrocktypes "github.com/aws/aws-sdk-go-v2/service/bedrock/types"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagent"
	"github.com/aws/smithy-go"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// --- Inference profiles ---

func (a *mqlAwsBedrock) inferenceProfiles() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return bedrockCollectRegionJobs(jobpool.CreatePool(a.getInferenceProfiles(conn), 5))
}

func (a *mqlAwsBedrock) getInferenceProfiles(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}
	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			svc := conn.Bedrock(region)
			ctx := context.Background()
			res := []any{}
			// Without a type filter the API returns only SYSTEM_DEFINED
			// profiles, which hid every application profile users create.
			for _, profileType := range bedrocktypes.InferenceProfileType("").Values() {
				paginator := bedrock.NewListInferenceProfilesPaginator(svc, &bedrock.ListInferenceProfilesInput{TypeEquals: profileType})
				for paginator.HasMorePages() {
					page, err := paginator.NextPage(ctx)
					if err != nil {
						if Is400AccessDeniedError(err) {
							log.Warn().Str("region", region).Msg("error accessing region for AWS API")
							return res, nil
						}
						if IsServiceNotAvailableInRegionError(err) {
							log.Debug().Str("region", region).Msg("bedrock is not available in region")
							return res, nil
						}
						return nil, err
					}
					for _, ip := range page.InferenceProfileSummaries {
						modelArns := make([]any, 0, len(ip.Models))
						for _, m := range ip.Models {
							if m.ModelArn != nil {
								modelArns = append(modelArns, *m.ModelArn)
							}
						}
						mqlIP, err := CreateResource(a.MqlRuntime, "aws.bedrock.inferenceProfile", map[string]*llx.RawData{
							"__id":        llx.StringDataPtr(ip.InferenceProfileArn),
							"arn":         llx.StringDataPtr(ip.InferenceProfileArn),
							"id":          llx.StringDataPtr(ip.InferenceProfileId),
							"name":        llx.StringDataPtr(ip.InferenceProfileName),
							"region":      llx.StringData(region),
							"status":      llx.StringData(string(ip.Status)),
							"type":        llx.StringData(string(ip.Type)),
							"description": llx.StringDataPtr(ip.Description),
							"modelArns":   llx.ArrayData(modelArns, types.String),
							"createdAt":   llx.TimeDataPtr(ip.CreatedAt),
							"updatedAt":   llx.TimeDataPtr(ip.UpdatedAt),
						})
						if err != nil {
							return nil, err
						}
						res = append(res, mqlIP)
					}
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func (a *mqlAwsBedrockInferenceProfile) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsBedrockInferenceProfile) models() ([]any, error) {
	if a.ModelArns.Error != nil {
		return nil, a.ModelArns.Error
	}
	res := make([]any, 0, len(a.ModelArns.Data))
	for _, raw := range a.ModelArns.Data {
		arn, ok := raw.(string)
		if !ok || arn == "" {
			continue
		}
		model, err := NewResource(a.MqlRuntime, "aws.bedrock.foundationModel",
			map[string]*llx.RawData{"modelArn": llx.StringData(arn)})
		if err != nil {
			return nil, err
		}
		res = append(res, model)
	}
	return res, nil
}

// --- Imported models ---

func (a *mqlAwsBedrock) importedModels() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return bedrockCollectRegionJobs(jobpool.CreatePool(a.getImportedModels(conn), 5))
}

// isBedrockModelImportNotOfferedError reports the answer Bedrock gives in a
// region without Custom Model Import: an AccessDeniedException about the
// account, whatever the caller's permissions are. A denial by a policy names the
// principal and the action instead ("User: ... is not authorized to perform:
// bedrock:ListImportedModels").
func isBedrockModelImportNotOfferedError(err error) bool {
	apiErr, ok := errors.AsType[smithy.APIError](err)
	return ok && apiErr.ErrorCode() == "AccessDeniedException" &&
		strings.Contains(apiErr.ErrorMessage(), "Your account is not authorized to invoke this API operation")
}

func (a *mqlAwsBedrock) getImportedModels(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}
	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			svc := conn.Bedrock(region)
			ctx := context.Background()
			res := []any{}
			paginator := bedrock.NewListImportedModelsPaginator(svc, &bedrock.ListImportedModelsInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					// Asked before Is400AccessDeniedError, which matches it too.
					if isBedrockModelImportNotOfferedError(err) || IsServiceNotAvailableInRegionError(err) {
						log.Debug().Err(err).Str("region", region).Msg("bedrock custom model import is not available in region")
						return res, nil
					}
					if Is400AccessDeniedError(err) {
						log.Warn().Err(err).Str("region", region).Str("permission", "bedrock:ListImportedModels").
							Msg("access denied listing bedrock imported models, skipping region")
						return res, nil
					}
					return nil, err
				}
				for _, im := range page.ModelSummaries {
					mqlIM, err := CreateResource(a.MqlRuntime, "aws.bedrock.importedModel", map[string]*llx.RawData{
						"__id":              llx.StringDataPtr(im.ModelArn),
						"arn":               llx.StringDataPtr(im.ModelArn),
						"name":              llx.StringDataPtr(im.ModelName),
						"region":            llx.StringData(region),
						"modelArchitecture": llx.StringDataPtr(im.ModelArchitecture),
						"instructSupported": llx.BoolDataPtr(im.InstructSupported),
						"createdAt":         llx.TimeDataPtr(im.CreationTime),
					})
					if err != nil {
						return nil, err
					}
					mqlIMRes := mqlIM.(*mqlAwsBedrockImportedModel)
					mqlIMRes.cacheRegion = region
					res = append(res, mqlIMRes)
				}
			}
			res = filterByTags(ctx, conn.Filters.General, res, func(item any) (map[string]any, error) {
				return item.(*mqlAwsBedrockImportedModel).tags()
			})
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

type mqlAwsBedrockImportedModelInternal struct {
	lazyTags
	cacheRegion string
	fetchLock   sync.Mutex
	fetched     bool
	detail      *bedrock.GetImportedModelOutput
}

func (a *mqlAwsBedrockImportedModel) id() (string, error) {
	return a.Arn.Data, nil
}

// initAwsBedrockImportedModel resolves an imported model from its ARN, which is
// how a discovered aws-bedrock-importedmodel asset is scanned. It reads the
// model with one GetImportedModel call and keeps that response as the model's
// detail, so the fields it backs need no second call.
func initAwsBedrockImportedModel(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if len(args) == 0 {
		if assetArn := getAssetIdentifier(runtime, connection.PlatformBedrockImportedmodel); assetArn != "" {
			args["arn"] = llx.StringData(assetArn)
		}
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch aws.bedrock.importedModel")
	}
	arnVal, ok := args["arn"].Value.(string)
	if !ok {
		return nil, nil, errors.New("wrong type for 'arn' in aws.bedrock.importedModel initialization, it must be a string")
	}
	region, _, err := regionAndIdFromArn(arnVal, "bedrock", "imported-model")
	if err != nil {
		return nil, nil, err
	}

	// Checked before the API call: discovery and earlier references have
	// usually built the resource already, and NewResource would discard this one
	// in favour of it.
	if cached := cachedByArn(runtime, ResourceAwsBedrockImportedModel, arnVal); cached != nil {
		return args, cached, nil
	}

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.Bedrock(region)
	detail, err := svc.GetImportedModel(context.Background(), &bedrock.GetImportedModelInput{ModelIdentifier: &arnVal})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, nil, llx.Forbidden(err, llx.WithPermissions("bedrock:GetImportedModel"))
		}
		return nil, nil, err
	}
	if detail == nil || detail.ModelArn == nil {
		return nil, nil, fmt.Errorf("aws.bedrock.importedModel with arn %q not found", arnVal)
	}

	res, err := CreateResource(runtime, "aws.bedrock.importedModel", map[string]*llx.RawData{
		"__id":              llx.StringDataPtr(detail.ModelArn),
		"arn":               llx.StringDataPtr(detail.ModelArn),
		"name":              llx.StringDataPtr(detail.ModelName),
		"region":            llx.StringData(region),
		"modelArchitecture": llx.StringDataPtr(detail.ModelArchitecture),
		"instructSupported": llx.BoolDataPtr(detail.InstructSupported),
		"createdAt":         llx.TimeDataPtr(detail.CreationTime),
	})
	if err != nil {
		return nil, nil, err
	}
	mqlIM := res.(*mqlAwsBedrockImportedModel)
	// CreateResource hands back the cached model when a list already built it,
	// and that one may already be in use, so take the lock rather than writing
	// over live state.
	mqlIM.fetchLock.Lock()
	if !mqlIM.fetched {
		mqlIM.cacheRegion = region
		mqlIM.detail = detail
		mqlIM.fetched = true
	}
	mqlIM.fetchLock.Unlock()
	return nil, mqlIM, nil
}

func (a *mqlAwsBedrockImportedModel) fetchDetail() (*bedrock.GetImportedModelOutput, error) {
	if a.fetched {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Bedrock(a.cacheRegion)
	ctx := context.Background()
	modelArn := a.Arn.Data
	detail, err := svc.GetImportedModel(ctx, &bedrock.GetImportedModelInput{ModelIdentifier: &modelArn})
	if err != nil {
		return nil, err
	}
	a.detail = detail
	a.fetched = true
	return a.detail, nil
}

// importJob resolves the job that imported the model with one
// GetModelImportJob call, and keeps the response as the job's detail.
func (a *mqlAwsBedrockImportedModel) importJob() (*mqlAwsBedrockModelImportJob, error) {
	model, err := a.fetchDetail()
	if err != nil {
		if Is400AccessDeniedError(err) {
			return refusedRead(err, "bedrock:GetImportedModel", &a.ImportJob)
		}
		return nil, err
	}
	jobArn := convert.ToValue(model.JobArn)
	if jobArn == "" {
		a.ImportJob.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	region := a.Region.Data
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	job, err := conn.Bedrock(region).GetModelImportJob(context.Background(), &bedrock.GetModelImportJobInput{JobIdentifier: &jobArn})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return refusedRead(err, "bedrock:GetModelImportJob", &a.ImportJob)
		}
		if isResourceNotFoundError(err) {
			a.ImportJob.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	res, err := CreateResource(a.MqlRuntime, "aws.bedrock.modelImportJob", map[string]*llx.RawData{
		"__id":             llx.StringData(jobArn),
		"jobArn":           llx.StringData(jobArn),
		"jobName":          llx.StringDataPtr(job.JobName),
		"region":           llx.StringData(region),
		"status":           llx.StringData(string(job.Status)),
		"importedModelArn": llx.StringDataPtr(job.ImportedModelArn),
		"createdAt":        llx.TimeDataPtr(job.CreationTime),
		"lastModifiedTime": llx.TimeDataPtr(job.LastModifiedTime),
		"endTime":          llx.TimeDataPtr(job.EndTime),
	})
	if err != nil {
		return nil, err
	}
	mqlJob := res.(*mqlAwsBedrockModelImportJob)
	// Does nothing when a job from the list already read its detail.
	mqlJob.detailOnce.Do(func() {
		mqlJob.cacheRegion = region
		mqlJob.detail = job
	})
	return mqlJob, nil
}

func (a *mqlAwsBedrockImportedModel) kmsKey() (*mqlAwsKmsKey, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.ModelKmsKeyArn == nil || *detail.ModelKmsKeyArn == "" {
		a.KmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.kms.key",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.ModelKmsKeyArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

// importedModelS3Uri returns the S3 URI an imported model came from, empty when
// GetImportedModel reports no S3 source.
func importedModelS3Uri(detail *bedrock.GetImportedModelOutput) string {
	if detail == nil {
		return ""
	}
	src, ok := detail.ModelDataSource.(*bedrocktypes.ModelDataSourceMemberS3DataSource)
	if !ok || src == nil {
		return ""
	}
	return convert.ToValue(src.Value.S3Uri)
}

func (a *mqlAwsBedrockImportedModel) modelDataSourceUri() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, "bedrock:GetImportedModel", &a.ModelDataSourceUri)
	}
	return nullOnEmpty(&a.ModelDataSourceUri, importedModelS3Uri(detail))
}

func (a *mqlAwsBedrockImportedModel) modelDataBucket() (*mqlAwsS3Bucket, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, "bedrock:GetImportedModel", &a.ModelDataBucket)
	}
	return s3BucketRefFromUri(a.MqlRuntime, importedModelS3Uri(detail), &a.ModelDataBucket)
}

func (a *mqlAwsBedrockImportedModel) importJobName() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, "bedrock:GetImportedModel", &a.ImportJobName)
	}
	return nullOnEmpty(&a.ImportJobName, convert.ToValue(detail.JobName))
}

func (a *mqlAwsBedrockImportedModel) importJobArn() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, "bedrock:GetImportedModel", &a.ImportJobArn)
	}
	return nullOnEmpty(&a.ImportJobArn, convert.ToValue(detail.JobArn))
}

// --- Prompts ---

func (a *mqlAwsBedrock) prompts() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return bedrockCollectRegionJobs(jobpool.CreatePool(a.getPrompts(conn), 5))
}

func (a *mqlAwsBedrock) getPrompts(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}
	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			svc := conn.BedrockAgent(region)
			ctx := context.Background()
			res := []any{}
			paginator := bedrockagent.NewListPromptsPaginator(svc, &bedrockagent.ListPromptsInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS API")
						return res, nil
					}
					if IsServiceNotAvailableInRegionError(err) {
						log.Debug().Str("region", region).Msg("bedrock is not available in region")
						return res, nil
					}
					return nil, err
				}
				for _, p := range page.PromptSummaries {
					mqlPrompt, err := CreateResource(a.MqlRuntime, "aws.bedrock.prompt", map[string]*llx.RawData{
						"__id":        llx.StringDataPtr(p.Arn),
						"arn":         llx.StringDataPtr(p.Arn),
						"id":          llx.StringDataPtr(p.Id),
						"name":        llx.StringDataPtr(p.Name),
						"region":      llx.StringData(region),
						"version":     llx.StringDataPtr(p.Version),
						"description": llx.StringDataPtr(p.Description),
						"createdAt":   llx.TimeDataPtr(p.CreatedAt),
						"updatedAt":   llx.TimeDataPtr(p.UpdatedAt),
					})
					if err != nil {
						return nil, err
					}
					res = append(res, mqlPrompt)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func (a *mqlAwsBedrockPrompt) id() (string, error) {
	return a.Arn.Data, nil
}

// --- Agent aliases ---

func (a *mqlAwsBedrockAgent) aliases() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgent(a.cacheRegion)
	ctx := context.Background()
	agentId := a.Id.Data
	region := a.Region.Data
	res := []any{}
	paginator := bedrockagent.NewListAgentAliasesPaginator(svc, &bedrockagent.ListAgentAliasesInput{AgentId: &agentId})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return res, nil
			}
			return nil, err
		}
		for _, al := range page.AgentAliasSummaries {
			aliasId := convert.ToValue(al.AgentAliasId)
			routing, err := convert.JsonToDictSlice(al.RoutingConfiguration)
			if err != nil {
				return nil, err
			}
			mqlAlias, err := CreateResource(a.MqlRuntime, "aws.bedrock.agent.alias", map[string]*llx.RawData{
				"__id":                 llx.StringData(region + "/" + agentId + "/alias/" + aliasId),
				"id":                   llx.StringDataPtr(al.AgentAliasId),
				"agentId":              llx.StringData(agentId),
				"name":                 llx.StringDataPtr(al.AgentAliasName),
				"region":               llx.StringData(region),
				"status":               llx.StringData(string(al.AgentAliasStatus)),
				"description":          llx.StringDataPtr(al.Description),
				"invocationState":      llx.StringData(string(al.AliasInvocationState)),
				"routingConfiguration": llx.ArrayData(routing, types.Dict),
				"createdAt":            llx.TimeDataPtr(al.CreatedAt),
				"updatedAt":            llx.TimeDataPtr(al.UpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlAlias)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrockAgentAlias) id() (string, error) {
	return a.Region.Data + "/" + a.AgentId.Data + "/alias/" + a.Id.Data, nil
}

// bedrockCollectRegionJobs runs a region-fanned job pool and flattens the
// []any results, mirroring the aggregation used elsewhere in this package.
func bedrockCollectRegionJobs(poolOfJobs *jobpool.Pool) ([]any, error) {
	poolOfJobs.Run()
	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	res := []any{}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

type mqlAwsBedrockInferenceProfileInternal struct {
	lazyTags
}

type mqlAwsBedrockPromptInternal struct {
	lazyTags
}

func (a *mqlAwsBedrockPrompt) customerEncryptionKey() (*mqlAwsKmsKey, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	resp, err := conn.BedrockAgent(a.Region.Data).GetPrompt(context.Background(), &bedrockagent.GetPromptInput{
		PromptIdentifier: &a.Id.Data,
	})
	if err != nil {
		return readError(err, "bedrock:GetPrompt", &a.CustomerEncryptionKey)
	}
	return kmsKeyFromRef(a.MqlRuntime, a.Region.Data, convert.ToValue(resp.CustomerEncryptionKeyArn), &a.CustomerEncryptionKey.State)
}

type mqlAwsBedrockAgentAliasInternal struct {
	lazyTags
}

func (a *mqlAwsBedrockImportedModel) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return bedrockTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockInferenceProfile) tags() (map[string]any, error) {
	// System-defined profiles are owned by AWS and cannot carry tags; the tag
	// call rejects their ARN as invalid, so answer without making it.
	if a.Type.Data == "SYSTEM_DEFINED" {
		return map[string]any{}, nil
	}
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return bedrockTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockPrompt) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return bedrockAgentTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

// The alias listing carries no ARN, so the alias is read once to learn it.
func (a *mqlAwsBedrockAgentAlias) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.BedrockAgent(a.Region.Data)
		agentId := a.AgentId.Data
		aliasId := a.Id.Data
		resp, err := svc.GetAgentAlias(context.Background(), &bedrockagent.GetAgentAliasInput{AgentId: &agentId, AgentAliasId: &aliasId})
		if err != nil {
			if Is400AccessDeniedError(err) {
				if plugin.StructuredErrors() {
					return nil, llx.Forbidden(err, llx.WithPermissions("bedrock:GetAgentAlias"))
				}
				return nil, errTagsUnreadable
			}
			return nil, err
		}
		if resp.AgentAlias == nil {
			return nil, errTagsUnreadable
		}
		return bedrockAgentTags(a.MqlRuntime, a.Region.Data, convert.ToValue(resp.AgentAlias.AgentAliasArn))
	})
}
