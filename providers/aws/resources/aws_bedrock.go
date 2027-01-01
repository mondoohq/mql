// Copyright Mondoo, Inc. 2024, 2027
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
	"github.com/aws/aws-sdk-go-v2/service/bedrock"
	bedrocktypes "github.com/aws/aws-sdk-go-v2/service/bedrock/types"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagent"
	bedrockagenttypes "github.com/aws/aws-sdk-go-v2/service/bedrockagent/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsBedrock) id() (string, error) {
	return "aws.bedrock", nil
}

// --- Foundation Models ---

func (a *mqlAwsBedrock) foundationModels() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	// ListFoundationModels returns a global catalog, identical across all regions.
	// Query once from the default region to avoid duplicates.
	svc := conn.Bedrock("")
	ctx := context.Background()

	resp, err := svc.ListFoundationModels(ctx, &bedrock.ListFoundationModelsInput{})
	if err != nil {
		if Is400AccessDeniedError(err) {
			log.Warn().Msg("error accessing bedrock API")
			return nil, nil
		}
		if IsServiceNotAvailableInRegionError(err) {
			log.Debug().Msg("bedrock is not available in the default region")
			return nil, nil
		}
		return nil, err
	}

	res := []any{}
	for _, fm := range resp.ModelSummaries {
		var lifecycleStatus string
		if fm.ModelLifecycle != nil {
			lifecycleStatus = string(fm.ModelLifecycle.Status)
		}

		mqlFM, err := CreateResource(a.MqlRuntime, "aws.bedrock.foundationModel",
			map[string]*llx.RawData{
				"__id":                       llx.StringDataPtr(fm.ModelArn),
				"modelArn":                   llx.StringDataPtr(fm.ModelArn),
				"modelId":                    llx.StringDataPtr(fm.ModelId),
				"modelName":                  llx.StringDataPtr(fm.ModelName),
				"providerName":               llx.StringDataPtr(fm.ProviderName),
				"inputModalities":            llx.ArrayData(enumSliceToAny(fm.InputModalities), types.String),
				"outputModalities":           llx.ArrayData(enumSliceToAny(fm.OutputModalities), types.String),
				"customizationsSupported":    llx.ArrayData(enumSliceToAny(fm.CustomizationsSupported), types.String),
				"inferenceTypesSupported":    llx.ArrayData(enumSliceToAny(fm.InferenceTypesSupported), types.String),
				"responseStreamingSupported": llx.BoolDataPtr(fm.ResponseStreamingSupported),
				"modelLifecycleStatus":       llx.StringData(lifecycleStatus),
			})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlFM)
	}
	return res, nil
}

// initAwsBedrockFoundationModel resolves a foundation model from its ARN, or
// from a model id plus region. Without it the typed baseModel and
// foundationModel references across the Bedrock resources resolve to a resource
// carrying only the identifier, leaving every other field unset.
func initAwsBedrockFoundationModel(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	var identifier, region string
	if args["modelArn"] != nil {
		arnVal, _ := args["modelArn"].Value.(string)
		parsed, err := arn.Parse(arnVal)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid bedrock foundation model arn %q: %w", arnVal, err)
		}
		identifier = arnVal
		region = parsed.Region
	} else if args["modelId"] != nil {
		identifier, _ = args["modelId"].Value.(string)
		if args["region"] == nil {
			return nil, nil, errors.New("region required to fetch bedrock foundation model by modelId")
		}
		region, _ = args["region"].Value.(string)
	} else {
		return nil, nil, errors.New("modelArn or modelId required to fetch bedrock foundation model")
	}
	if identifier == "" || region == "" {
		return nil, nil, errors.New("modelArn, or modelId and region, required to fetch bedrock foundation model")
	}

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.Bedrock(region)
	resp, err := svc.GetFoundationModel(context.Background(), &bedrock.GetFoundationModelInput{
		ModelIdentifier: &identifier,
	})
	if err != nil {
		return nil, nil, err
	}
	if resp == nil || resp.ModelDetails == nil {
		return nil, nil, fmt.Errorf("aws.bedrock.foundationModel %q not found", identifier)
	}
	m := resp.ModelDetails

	lifecycleStatus := ""
	if m.ModelLifecycle != nil {
		lifecycleStatus = string(m.ModelLifecycle.Status)
	}

	res, err := CreateResource(runtime, "aws.bedrock.foundationModel",
		map[string]*llx.RawData{
			"__id":                       llx.StringDataPtr(m.ModelArn),
			"modelArn":                   llx.StringDataPtr(m.ModelArn),
			"modelId":                    llx.StringDataPtr(m.ModelId),
			"modelName":                  llx.StringDataPtr(m.ModelName),
			"providerName":               llx.StringDataPtr(m.ProviderName),
			"inputModalities":            llx.ArrayData(enumSliceToAny(m.InputModalities), types.String),
			"outputModalities":           llx.ArrayData(enumSliceToAny(m.OutputModalities), types.String),
			"customizationsSupported":    llx.ArrayData(enumSliceToAny(m.CustomizationsSupported), types.String),
			"inferenceTypesSupported":    llx.ArrayData(enumSliceToAny(m.InferenceTypesSupported), types.String),
			"responseStreamingSupported": llx.BoolDataPtr(m.ResponseStreamingSupported),
			"modelLifecycleStatus":       llx.StringData(lifecycleStatus),
		})
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

func (a *mqlAwsBedrockFoundationModel) id() (string, error) {
	return a.ModelArn.Data, nil
}

// enumSliceToAny converts a slice of any enum type (that implements ~string) to []any
func enumSliceToAny[T ~string](s []T) []any {
	res := make([]any, len(s))
	for i, v := range s {
		res[i] = string(v)
	}
	return res
}

// --- Custom Models ---

func (a *mqlAwsBedrock) customModels() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getCustomModels(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrock) getCustomModels(conn *connection.AwsConnection) []*jobpool.Job {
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

			paginator := bedrock.NewListCustomModelsPaginator(svc, &bedrock.ListCustomModelsInput{})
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

				for _, cm := range page.ModelSummaries {
					mqlCM, err := CreateResource(a.MqlRuntime, "aws.bedrock.customModel",
						bedrockCustomModelArgs(cm.ModelArn, cm.ModelName, region, cm.CustomizationType, cm.CreationTime, cm.ModelStatus))
					if err != nil {
						return nil, err
					}
					mqlCMRes := mqlCM.(*mqlAwsBedrockCustomModel)
					mqlCMRes.cacheRegion = region
					mqlCMRes.cacheBaseModelArn = convert.ToValue(cm.BaseModelArn)
					res = append(res, mqlCM)
				}
			}
			res = filterByTags(ctx, conn.Filters.General, res, func(item any) (map[string]any, error) {
				return item.(*mqlAwsBedrockCustomModel).tags()
			})
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

type mqlAwsBedrockCustomModelInternal struct {
	lazyTags
	cacheBaseModelArn string
	cacheRegion       string
	cacheKmsKeyId     *string
	fetched           bool
	lock              sync.Mutex
	detail            *bedrock.GetCustomModelOutput
}

// initAwsBedrockCustomModel resolves a custom model from its ARN so the typed
// references to it (from a customization job, and from anything else naming a
// custom model) resolve to a populated resource. A discovered
// aws-bedrock-custommodel asset supplies the ARN itself.
func initAwsBedrockCustomModel(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if len(args) == 0 {
		if assetArn := getAssetIdentifier(runtime, connection.PlatformBedrockCustommodel); assetArn != "" {
			args["modelArn"] = llx.StringData(assetArn)
		}
	}

	if args["modelArn"] == nil {
		return nil, nil, errors.New("modelArn required to fetch bedrock custom model")
	}
	modelArn, _ := args["modelArn"].Value.(string)
	parsed, err := arn.Parse(modelArn)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid bedrock custom model arn %q: %w", modelArn, err)
	}
	region := parsed.Region

	// Checked before the API call: discovery and earlier references have
	// usually built the resource already, and NewResource would discard this one
	// in favour of it.
	if cached := cachedByArn(runtime, ResourceAwsBedrockCustomModel, modelArn); cached != nil {
		return args, cached, nil
	}

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.Bedrock(region)
	resp, err := svc.GetCustomModel(context.Background(), &bedrock.GetCustomModelInput{
		ModelIdentifier: &modelArn,
	})
	if err != nil {
		return nil, nil, err
	}
	if resp == nil {
		return nil, nil, fmt.Errorf("aws.bedrock.customModel %q not found", modelArn)
	}

	res, err := CreateResource(runtime, "aws.bedrock.customModel",
		bedrockCustomModelArgs(resp.ModelArn, resp.ModelName, region, resp.CustomizationType, resp.CreationTime, resp.ModelStatus))
	if err != nil {
		return nil, nil, err
	}
	mqlCM := res.(*mqlAwsBedrockCustomModel)
	mqlCM.cacheRegion = region
	// The base model is not an argument: the schema exposes it as the typed
	// baseModel accessor, which reads the ARN back off the internal cache.
	// Seeding it here is what makes that accessor resolve on this path as well
	// as on the listing path.
	mqlCM.cacheBaseModelArn = convert.ToValue(resp.BaseModelArn)
	// Seed the detail this init already fetched so the computed fields do not
	// repeat the GetCustomModel call. CreateResource may have returned an instance
	// already cached (and already in use) from the custom-models lister, so take
	// the lock rather than writing over live state.
	mqlCM.lock.Lock()
	if !mqlCM.fetched {
		mqlCM.cacheKmsKeyId = resp.ModelKmsKeyArn
		mqlCM.detail = resp
		mqlCM.fetched = true
	}
	mqlCM.lock.Unlock()
	return nil, mqlCM, nil
}

// bedrockCustomModelArgs maps a custom model onto the fields
// aws.bedrock.customModel declares. Every key has to be a settable field:
// SetAllData fails the whole resource on an unknown one, so the base model,
// which the schema exposes through the typed baseModel accessor, is seeded on
// the internal cache instead of passed here.
func bedrockCustomModelArgs(modelArn, modelName *string, region string, customizationType bedrocktypes.CustomizationType, createdAt *time.Time, status bedrocktypes.ModelStatus) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":              llx.StringDataPtr(modelArn),
		"modelArn":          llx.StringDataPtr(modelArn),
		"modelName":         llx.StringDataPtr(modelName),
		"region":            llx.StringData(region),
		"customizationType": llx.StringData(string(customizationType)),
		"createdAt":         llx.TimeDataPtr(createdAt),
		"status":            llx.StringData(string(status)),
	}
}

func (a *mqlAwsBedrockCustomModel) failureMessage() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if resp.FailureMessage == nil {
		a.FailureMessage.State = plugin.StateIsNull | plugin.StateIsSet
		return "", nil
	}
	return *resp.FailureMessage, nil
}

func (a *mqlAwsBedrockCustomModel) id() (string, error) {
	return a.ModelArn.Data, nil
}

func (a *mqlAwsBedrockCustomModel) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return bedrockTags(a.MqlRuntime, a.Region.Data, a.ModelArn.Data)
	})
}

func (a *mqlAwsBedrockCustomModel) fetchDetail() (*bedrock.GetCustomModelOutput, error) {
	if a.fetched {
		return a.detail, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched {
		return a.detail, nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Bedrock(a.cacheRegion)
	ctx := context.Background()

	modelId := a.ModelArn.Data
	resp, err := svc.GetCustomModel(ctx, &bedrock.GetCustomModelInput{
		ModelIdentifier: &modelId,
	})
	if err != nil {
		return nil, err
	}
	a.cacheKmsKeyId = resp.ModelKmsKeyArn
	a.fetched = true
	a.detail = resp
	return resp, nil
}

func (a *mqlAwsBedrockCustomModel) baseModel() (*mqlAwsBedrockFoundationModel, error) {
	arnVal := a.cacheBaseModelArn
	if arnVal == "" {
		a.BaseModel.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.bedrock.foundationModel",
		map[string]*llx.RawData{"modelArn": llx.StringData(arnVal)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsBedrockFoundationModel), nil
}

func (a *mqlAwsBedrockCustomModel) kmsKey() (*mqlAwsKmsKey, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if resp.ModelKmsKeyArn == nil || *resp.ModelKmsKeyArn == "" {
		a.KmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	mqlKey, err := NewResource(a.MqlRuntime, "aws.kms.key",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(resp.ModelKmsKeyArn)})
	if err != nil {
		return nil, err
	}
	return mqlKey.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsBedrockCustomModel) trainingDataConfig() (any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	result, _ := convert.JsonToDict(resp.TrainingDataConfig)
	return result, nil
}

func (a *mqlAwsBedrockCustomModel) outputDataConfig() (any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	result, _ := convert.JsonToDict(resp.OutputDataConfig)
	return result, nil
}

func (a *mqlAwsBedrockCustomModel) trainingDataBucket() (*mqlAwsS3Bucket, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	uri := ""
	if resp != nil && resp.TrainingDataConfig != nil {
		uri = convert.ToValue(resp.TrainingDataConfig.S3Uri)
	}
	return s3BucketRefFromUri(a.MqlRuntime, uri, &a.TrainingDataBucket)
}

func (a *mqlAwsBedrockCustomModel) outputDataBucket() (*mqlAwsS3Bucket, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	uri := ""
	if resp != nil && resp.OutputDataConfig != nil {
		uri = convert.ToValue(resp.OutputDataConfig.S3Uri)
	}
	return s3BucketRefFromUri(a.MqlRuntime, uri, &a.OutputDataBucket)
}

// --- Guardrails ---

func (a *mqlAwsBedrock) guardrails() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getGuardrails(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrock) getGuardrails(conn *connection.AwsConnection) []*jobpool.Job {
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

			paginator := bedrock.NewListGuardrailsPaginator(svc, &bedrock.ListGuardrailsInput{})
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

				for _, g := range page.Guardrails {
					mqlG, err := newMqlBedrockGuardrail(a.MqlRuntime, g, region)
					if err != nil {
						return nil, err
					}
					res = append(res, mqlG)
				}
			}
			res = filterByTags(ctx, conn.Filters.General, res, func(item any) (map[string]any, error) {
				return item.(*mqlAwsBedrockGuardrail).tags()
			})
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func newMqlBedrockGuardrail(runtime *plugin.Runtime, g bedrocktypes.GuardrailSummary, region string) (*mqlAwsBedrockGuardrail, error) {
	res, err := CreateResource(runtime, "aws.bedrock.guardrail",
		bedrockGuardrailArgs(g.Arn, g.Id, g.Name, region, g.Status, g.Version, g.Description, g.CreatedAt, g.UpdatedAt))
	if err != nil {
		return nil, err
	}
	mqlG := res.(*mqlAwsBedrockGuardrail)
	mqlG.cacheRegion = region
	return mqlG, nil
}

// bedrockGuardrailArgs maps a guardrail, from the ListGuardrails summary or
// the GetGuardrail response, onto the fields aws.bedrock.guardrail declares.
func bedrockGuardrailArgs(guardrailArn, id, name *string, region string, status bedrocktypes.GuardrailStatus, version, description *string, createdAt, updatedAt *time.Time) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringDataPtr(guardrailArn),
		"arn":         llx.StringDataPtr(guardrailArn),
		"id":          llx.StringDataPtr(id),
		"name":        llx.StringDataPtr(name),
		"region":      llx.StringData(region),
		"status":      llx.StringData(string(status)),
		"version":     llx.StringDataPtr(version),
		"description": llx.StringDataPtr(description),
		"createdAt":   llx.TimeDataPtr(createdAt),
		"updatedAt":   llx.TimeDataPtr(updatedAt),
	}
}

type mqlAwsBedrockGuardrailInternal struct {
	lazyTags
	cacheRegion string
	fetched     bool
	lock        sync.Mutex
	detail      *bedrock.GetGuardrailOutput
}

// initAwsBedrockGuardrail resolves a guardrail from its ARN, or from an id plus
// region, so the typed guardrail references on agents and on the account's
// enforced-guardrail configuration resolve to a populated resource rather than
// a husk carrying only the identifier. A discovered aws-bedrock-guardrail asset
// supplies the ARN itself.
func initAwsBedrockGuardrail(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if len(args) == 0 {
		if assetArn := getAssetIdentifier(runtime, connection.PlatformBedrockGuardrail); assetArn != "" {
			args["arn"] = llx.StringData(assetArn)
		}
	}

	var identifier, region string
	if args["arn"] != nil {
		arnVal, _ := args["arn"].Value.(string)
		parsed, err := arn.Parse(arnVal)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid bedrock guardrail arn %q: %w", arnVal, err)
		}
		identifier = arnVal
		region = parsed.Region
	} else if args["id"] != nil {
		identifier, _ = args["id"].Value.(string)
		if args["region"] == nil {
			return nil, nil, errors.New("region required to fetch bedrock guardrail by id")
		}
		region, _ = args["region"].Value.(string)
	} else {
		return nil, nil, errors.New("arn or id required to fetch bedrock guardrail")
	}
	if identifier == "" || region == "" {
		return nil, nil, errors.New("arn or id and region required to fetch bedrock guardrail")
	}

	// Checked before the API call: discovery and earlier references have
	// usually built the resource already, and NewResource would discard this one
	// in favour of it.
	if cached := cachedByArn(runtime, ResourceAwsBedrockGuardrail, identifier); cached != nil {
		return args, cached, nil
	}

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.Bedrock(region)
	resp, err := svc.GetGuardrail(context.Background(), &bedrock.GetGuardrailInput{
		GuardrailIdentifier: &identifier,
	})
	if err != nil {
		return nil, nil, err
	}
	if resp == nil {
		return nil, nil, fmt.Errorf("aws.bedrock.guardrail %q not found", identifier)
	}

	res, err := CreateResource(runtime, "aws.bedrock.guardrail",
		bedrockGuardrailArgs(resp.GuardrailArn, resp.GuardrailId, resp.Name, region, resp.Status, resp.Version, resp.Description, resp.CreatedAt, resp.UpdatedAt))
	if err != nil {
		return nil, nil, err
	}
	mqlG := res.(*mqlAwsBedrockGuardrail)
	mqlG.cacheRegion = region
	// The detail call this init already made covers every computed field, so seed
	// it rather than letting the first field read repeat the request. CreateResource
	// may have returned an instance already cached (and already in use) from the
	// guardrails lister, so take the lock rather than writing over live state.
	mqlG.lock.Lock()
	if !mqlG.fetched {
		mqlG.detail = resp
		mqlG.fetched = true
	}
	mqlG.lock.Unlock()
	return nil, mqlG, nil
}

func (a *mqlAwsBedrockGuardrail) id() (string, error) {
	return a.Arn.Data, nil
}

// versions lists every version of the guardrail. ListGuardrails returns them
// only when asked for the guardrail by its ARN.
func (a *mqlAwsBedrockGuardrail) versions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	paginator := bedrock.NewListGuardrailsPaginator(conn.Bedrock(a.Region.Data), &bedrock.ListGuardrailsInput{
		GuardrailIdentifier: &a.Arn.Data,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return refusedRead(err, "bedrock:ListGuardrails", &a.Versions)
			}
			return nil, err
		}
		for _, v := range page.Guardrails {
			mqlVersion, err := CreateResource(a.MqlRuntime, "aws.bedrock.guardrailVersion", map[string]*llx.RawData{
				"__id":        llx.StringData(a.Arn.Data + "/version/" + convert.ToValue(v.Version)),
				"version":     llx.StringDataPtr(v.Version),
				"status":      llx.StringData(string(v.Status)),
				"description": llx.StringDataPtr(v.Description),
				"createdAt":   llx.TimeDataPtr(v.CreatedAt),
				"updatedAt":   llx.TimeDataPtr(v.UpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlVersion)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrockGuardrail) fetchDetail() (*bedrock.GetGuardrailOutput, error) {
	if a.fetched {
		return a.detail, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched {
		return a.detail, nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Bedrock(a.cacheRegion)
	ctx := context.Background()

	guardrailId := a.Id.Data
	resp, err := svc.GetGuardrail(ctx, &bedrock.GetGuardrailInput{
		GuardrailIdentifier: &guardrailId,
	})
	if err != nil {
		return nil, err
	}
	a.fetched = true
	a.detail = resp
	return resp, nil
}

func (a *mqlAwsBedrockGuardrail) kmsKey() (*mqlAwsKmsKey, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if resp.KmsKeyArn == nil || *resp.KmsKeyArn == "" {
		a.KmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	mqlKey, err := NewResource(a.MqlRuntime, "aws.kms.key",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(resp.KmsKeyArn)})
	if err != nil {
		return nil, err
	}
	return mqlKey.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsBedrockGuardrail) statusReasons() ([]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return convert.SliceAnyToInterface(resp.StatusReasons), nil
}

func (a *mqlAwsBedrockGuardrail) failureRecommendations() ([]any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return convert.SliceAnyToInterface(resp.FailureRecommendations), nil
}

func (a *mqlAwsBedrockGuardrail) contentPolicy() (any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	result, _ := convert.JsonToDict(resp.ContentPolicy)
	return result, nil
}

func (a *mqlAwsBedrockGuardrail) sensitiveInformationPolicy() (any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	result, _ := convert.JsonToDict(resp.SensitiveInformationPolicy)
	return result, nil
}

func (a *mqlAwsBedrockGuardrail) topicPolicy() (any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	result, _ := convert.JsonToDict(resp.TopicPolicy)
	return result, nil
}

func (a *mqlAwsBedrockGuardrail) wordPolicy() (any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	result, _ := convert.JsonToDict(resp.WordPolicy)
	return result, nil
}

func (a *mqlAwsBedrockGuardrail) contextualGroundingPolicy() (any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	result, _ := convert.JsonToDict(resp.ContextualGroundingPolicy)
	return result, nil
}

func (a *mqlAwsBedrockGuardrail) automatedReasoningPolicy() (any, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	result, _ := convert.JsonToDict(resp.AutomatedReasoningPolicy)
	return result, nil
}

func (a *mqlAwsBedrockGuardrail) crossRegionProfileArn() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if resp.CrossRegionDetails == nil {
		return "", nil
	}
	return convert.ToValue(resp.CrossRegionDetails.GuardrailProfileArn), nil
}

func (a *mqlAwsBedrockGuardrail) blockedInputMessaging() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(resp.BlockedInputMessaging), nil
}

func (a *mqlAwsBedrockGuardrail) blockedOutputsMessaging() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(resp.BlockedOutputsMessaging), nil
}

// --- Model Invocation Logging Configurations ---

func (a *mqlAwsBedrock) modelInvocationLoggingConfigurations() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getModelInvocationLoggingConfigurations(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrock) getModelInvocationLoggingConfigurations(conn *connection.AwsConnection) []*jobpool.Job {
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

			resp, err := svc.GetModelInvocationLoggingConfiguration(ctx, &bedrock.GetModelInvocationLoggingConfigurationInput{})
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

			if resp.LoggingConfig != nil {
				lc := resp.LoggingConfig
				cwConfig, _ := convert.JsonToDict(lc.CloudWatchConfig)
				s3Config, _ := convert.JsonToDict(lc.S3Config)

				mqlLC, err := CreateResource(a.MqlRuntime, "aws.bedrock.modelInvocationLoggingConfiguration",
					map[string]*llx.RawData{
						"__id":                         llx.StringData("aws.bedrock.modelInvocationLoggingConfiguration/" + region),
						"region":                       llx.StringData(region),
						"cloudWatchConfig":             llx.DictData(cwConfig),
						"s3Config":                     llx.DictData(s3Config),
						"textDataDeliveryEnabled":      llx.BoolDataPtr(lc.TextDataDeliveryEnabled),
						"imageDataDeliveryEnabled":     llx.BoolDataPtr(lc.ImageDataDeliveryEnabled),
						"embeddingDataDeliveryEnabled": llx.BoolDataPtr(lc.EmbeddingDataDeliveryEnabled),
						"videoDataDeliveryEnabled":     llx.BoolDataPtr(lc.VideoDataDeliveryEnabled),
						"audioDataDeliveryEnabled":     llx.BoolDataPtr(lc.AudioDataDeliveryEnabled),
					})
				if err != nil {
					return nil, err
				}
				mqlLC.(*mqlAwsBedrockModelInvocationLoggingConfiguration).cacheDestinations = bedrockLoggingDestinationsFrom(lc)
				res = append(res, mqlLC)
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func (a *mqlAwsBedrockModelInvocationLoggingConfiguration) id() (string, error) {
	return "aws.bedrock.modelInvocationLoggingConfiguration/" + a.Region.Data, nil
}

type mqlAwsBedrockModelInvocationLoggingConfigurationInternal struct {
	cacheDestinations bedrockLoggingDestinations
}

// bedrockLoggingDestinations holds the places a region's model invocation
// logs are delivered to. Each value is empty when that destination is not
// configured.
type bedrockLoggingDestinations struct {
	logGroupName      string
	roleArn           string
	s3BucketName      string
	largeDataS3Bucket string
}

func bedrockLoggingDestinationsFrom(lc *bedrocktypes.LoggingConfig) bedrockLoggingDestinations {
	d := bedrockLoggingDestinations{}
	if lc == nil {
		return d
	}
	if cw := lc.CloudWatchConfig; cw != nil {
		d.logGroupName = convert.ToValue(cw.LogGroupName)
		d.roleArn = convert.ToValue(cw.RoleArn)
		if cw.LargeDataDeliveryS3Config != nil {
			d.largeDataS3Bucket = convert.ToValue(cw.LargeDataDeliveryS3Config.BucketName)
		}
	}
	if lc.S3Config != nil {
		d.s3BucketName = convert.ToValue(lc.S3Config.BucketName)
	}
	return d
}

func (a *mqlAwsBedrockModelInvocationLoggingConfiguration) logGroup() (*mqlAwsCloudwatchLoggroup, error) {
	name := a.cacheDestinations.logGroupName
	if name == "" {
		a.LogGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	// Bedrock writes only to a log group in the configuration's own region and
	// account, so the ARN is built from those rather than searched for.
	res, err := NewResource(a.MqlRuntime, "aws.cloudwatch.loggroup", map[string]*llx.RawData{
		"arn": llx.StringData(fmt.Sprintf(logGroupArnPattern, a.Region.Data, conn.AccountId(), name)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsCloudwatchLoggroup), nil
}

func (a *mqlAwsBedrockModelInvocationLoggingConfiguration) iamRole() (*mqlAwsIamRole, error) {
	roleArn := a.cacheDestinations.roleArn
	if roleArn == "" {
		a.IamRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.iam.role", map[string]*llx.RawData{"arn": llx.StringData(roleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsBedrockModelInvocationLoggingConfiguration) s3Bucket() (*mqlAwsS3Bucket, error) {
	return bedrockS3BucketByName(a.MqlRuntime, a.cacheDestinations.s3BucketName, &a.S3Bucket)
}

func (a *mqlAwsBedrockModelInvocationLoggingConfiguration) largeDataS3Bucket() (*mqlAwsS3Bucket, error) {
	return bedrockS3BucketByName(a.MqlRuntime, a.cacheDestinations.largeDataS3Bucket, &a.LargeDataS3Bucket)
}

func bedrockS3BucketByName(runtime *plugin.Runtime, name string, field *plugin.TValue[*mqlAwsS3Bucket]) (*mqlAwsS3Bucket, error) {
	if name == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, "aws.s3.bucket", map[string]*llx.RawData{"name": llx.StringData(name)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsS3Bucket), nil
}

// --- Provisioned Model Throughputs ---

func (a *mqlAwsBedrock) provisionedModelThroughputs() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getProvisionedModelThroughputs(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrock) getProvisionedModelThroughputs(conn *connection.AwsConnection) []*jobpool.Job {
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

			paginator := bedrock.NewListProvisionedModelThroughputsPaginator(svc, &bedrock.ListProvisionedModelThroughputsInput{})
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

				for _, pt := range page.ProvisionedModelSummaries {
					mqlPT, err := CreateResource(a.MqlRuntime, "aws.bedrock.provisionedModelThroughput",
						map[string]*llx.RawData{
							"__id":                 llx.StringDataPtr(pt.ProvisionedModelArn),
							"provisionedModelArn":  llx.StringDataPtr(pt.ProvisionedModelArn),
							"provisionedModelName": llx.StringDataPtr(pt.ProvisionedModelName),
							"region":               llx.StringData(region),
							"modelArn":             llx.StringDataPtr(pt.ModelArn),
							"modelUnits":           llx.IntData(int64(convert.ToValue(pt.DesiredModelUnits))),
							"status":               llx.StringData(string(pt.Status)),
							"commitmentDuration":   llx.StringData(string(pt.CommitmentDuration)),
						})
					if err != nil {
						return nil, err
					}
					mqlPT.(*mqlAwsBedrockProvisionedModelThroughput).cacheFoundationModelArn = convert.ToValue(pt.FoundationModelArn)
					res = append(res, mqlPT)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func (a *mqlAwsBedrockProvisionedModelThroughput) id() (string, error) {
	return a.ProvisionedModelArn.Data, nil
}

func (a *mqlAwsBedrockProvisionedModelThroughput) foundationModel() (*mqlAwsBedrockFoundationModel, error) {
	arnVal := a.cacheFoundationModelArn
	if arnVal == "" {
		a.FoundationModel.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.bedrock.foundationModel",
		map[string]*llx.RawData{"modelArn": llx.StringData(arnVal)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsBedrockFoundationModel), nil
}

func (a *mqlAwsBedrockProvisionedModelThroughput) customModel() (*mqlAwsBedrockCustomModel, error) {
	if !isBedrockCustomModelArn(a.ModelArn.Data) {
		a.CustomModel.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.bedrock.customModel",
		map[string]*llx.RawData{"modelArn": llx.StringData(a.ModelArn.Data)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsBedrockCustomModel), nil
}

// isBedrockCustomModelArn reports whether a model ARN names a custom model
// (arn:aws:bedrock:<region>:<account>:custom-model/...), as opposed to a
// foundation model, an imported model, or anything else a provisioned
// throughput can serve.
func isBedrockCustomModelArn(modelArn string) bool {
	parsed, err := arn.Parse(modelArn)
	if err != nil {
		return false
	}
	return parsed.Service == "bedrock" && strings.HasPrefix(parsed.Resource, "custom-model/")
}

func (a *mqlAwsBedrock) advancedPromptOptimizationJobs() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getAdvancedPromptOptimizationJobs(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrock) getAdvancedPromptOptimizationJobs(conn *connection.AwsConnection) []*jobpool.Job {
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

			paginator := bedrock.NewListAdvancedPromptOptimizationJobsPaginator(svc, &bedrock.ListAdvancedPromptOptimizationJobsInput{})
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

				for _, j := range page.JobSummaries {
					mqlJob, err := CreateResource(a.MqlRuntime, "aws.bedrock.advancedPromptOptimizationJob",
						map[string]*llx.RawData{
							"__id":           llx.StringDataPtr(j.JobArn),
							"arn":            llx.StringDataPtr(j.JobArn),
							"name":           llx.StringDataPtr(j.JobName),
							"region":         llx.StringData(region),
							"status":         llx.StringData(string(j.JobStatus)),
							"createdAt":      llx.TimeDataPtr(j.CreationTime),
							"lastModifiedAt": llx.TimeDataPtr(j.LastModifiedTime),
						})
					if err != nil {
						return nil, err
					}
					res = append(res, mqlJob)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func (a *mqlAwsBedrockAdvancedPromptOptimizationJob) id() (string, error) {
	return a.Arn.Data, nil
}

type mqlAwsBedrockAdvancedPromptOptimizationJobInternal struct {
	lazyTags
	detailOnce sync.Once
	detailErr  error
	detail     *bedrock.GetAdvancedPromptOptimizationJobOutput
}

func (a *mqlAwsBedrockAdvancedPromptOptimizationJob) fetchDetail() (*bedrock.GetAdvancedPromptOptimizationJobOutput, error) {
	a.detailOnce.Do(func() {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.Bedrock(a.Region.Data)
		ctx := context.Background()
		jobIdentifier := a.Arn.Data
		a.detail, a.detailErr = svc.GetAdvancedPromptOptimizationJob(ctx, &bedrock.GetAdvancedPromptOptimizationJobInput{
			JobIdentifier: &jobIdentifier,
		})
	})
	return a.detail, a.detailErr
}

func (a *mqlAwsBedrockAdvancedPromptOptimizationJob) description() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(detail.JobDescription), nil
}

func (a *mqlAwsBedrockAdvancedPromptOptimizationJob) inputS3Uri() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail.InputConfig == nil {
		return "", nil
	}
	return convert.ToValue(detail.InputConfig.S3Uri), nil
}

func (a *mqlAwsBedrockAdvancedPromptOptimizationJob) outputS3Uri() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail.OutputConfig == nil {
		return "", nil
	}
	return convert.ToValue(detail.OutputConfig.S3Uri), nil
}

func (a *mqlAwsBedrockAdvancedPromptOptimizationJob) encryptionKey() (*mqlAwsKmsKey, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail.EncryptionKeyArn == nil || *detail.EncryptionKeyArn == "" {
		a.EncryptionKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.kms.key",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.EncryptionKeyArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsBedrockAdvancedPromptOptimizationJob) failureMessage() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	return convert.ToValue(detail.FailureMessage), nil
}

func (a *mqlAwsBedrockAdvancedPromptOptimizationJob) modelConfigurations() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDictSlice(detail.ModelConfigurations)
}

// --- Bedrock Agents ---

func (a *mqlAwsBedrock) agents() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getAgents(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrock) getAgents(conn *connection.AwsConnection) []*jobpool.Job {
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

			paginator := bedrockagent.NewListAgentsPaginator(svc, &bedrockagent.ListAgentsInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS API")
						return res, nil
					}
					if IsServiceNotAvailableInRegionError(err) {
						log.Debug().Str("region", region).Msg("bedrock agents is not available in region")
						return res, nil
					}
					return nil, err
				}

				for _, ag := range page.AgentSummaries {
					compositeID := "aws.bedrock.agent/" + region + "/" + convert.ToValue(ag.AgentId)
					mqlAg, err := CreateResource(a.MqlRuntime, "aws.bedrock.agent",
						map[string]*llx.RawData{
							"__id":   llx.StringData(compositeID),
							"id":     llx.StringDataPtr(ag.AgentId),
							"name":   llx.StringDataPtr(ag.AgentName),
							"region": llx.StringData(region),
							"status": llx.StringData(string(ag.AgentStatus)),
						})
					if err != nil {
						return nil, err
					}
					mqlAgRes := mqlAg.(*mqlAwsBedrockAgent)
					mqlAgRes.cacheRegion = region
					res = append(res, mqlAg)
				}
			}
			res = filterByTags(ctx, conn.Filters.General, res, func(item any) (map[string]any, error) {
				return item.(*mqlAwsBedrockAgent).tags()
			})
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

type mqlAwsBedrockAgentInternal struct {
	lazyTags
	cacheRegion string
	detailOnce  sync.Once
	detailErr   error
	detail      *bedrockagent.GetAgentOutput
}

func (a *mqlAwsBedrockAgent) id() (string, error) {
	return "aws.bedrock.agent/" + a.Region.Data + "/" + a.Id.Data, nil
}

// initAwsBedrockAgent resolves a single agent from its ARN, which is how a
// discovered aws-bedrock-agent asset is scanned. It reads the agent with one
// GetAgent call and keeps that response as the agent's detail, so the fields
// it backs need no second call.
func initAwsBedrockAgent(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if len(args) == 0 {
		if assetArn := getAssetIdentifier(runtime, connection.PlatformBedrockAgent); assetArn != "" {
			args["arn"] = llx.StringData(assetArn)
		}
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch aws.bedrock.agent")
	}
	arnVal, ok := args["arn"].Value.(string)
	if !ok {
		return nil, nil, errors.New("wrong type for 'arn' in aws.bedrock.agent initialization, it must be a string")
	}
	region, agentId, err := regionAndIdFromArn(arnVal, "bedrock", "agent")
	if err != nil {
		return nil, nil, err
	}

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgent(region)
	detail, err := svc.GetAgent(context.Background(), &bedrockagent.GetAgentInput{AgentId: &agentId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, nil, llx.Forbidden(err, llx.WithPermissions("bedrock:GetAgent"))
		}
		return nil, nil, err
	}
	if detail.Agent == nil {
		return nil, nil, fmt.Errorf("aws.bedrock.agent with arn %q not found", arnVal)
	}

	resource, err := CreateResource(runtime, ResourceAwsBedrockAgent, map[string]*llx.RawData{
		"__id":   llx.StringData("aws.bedrock.agent/" + region + "/" + agentId),
		"id":     llx.StringData(agentId),
		"name":   llx.StringDataPtr(detail.Agent.AgentName),
		"region": llx.StringData(region),
		"status": llx.StringData(string(detail.Agent.AgentStatus)),
	})
	if err != nil {
		return nil, nil, err
	}

	mqlAg := resource.(*mqlAwsBedrockAgent)
	// CreateResource hands back the cached agent when a list already built it.
	// The Once keeps whatever detail that one fetched; on a fresh agent it
	// records this response so the detail fields need no second call.
	mqlAg.detailOnce.Do(func() {
		mqlAg.cacheRegion = region
		mqlAg.detail = detail
	})
	return nil, mqlAg, nil
}

func (a *mqlAwsBedrockAgent) fetchDetail() (*bedrockagent.GetAgentOutput, error) {
	a.detailOnce.Do(func() {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.BedrockAgent(a.cacheRegion)
		ctx := context.Background()
		agentId := a.Id.Data
		a.detail, a.detailErr = svc.GetAgent(ctx, &bedrockagent.GetAgentInput{AgentId: &agentId})
	})
	return a.detail, a.detailErr
}

func (a *mqlAwsBedrockAgent) arn() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.Agent == nil {
		return "", nil
	}
	return convert.ToValue(detail.Agent.AgentArn), nil
}

func (a *mqlAwsBedrockAgent) description() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.Agent == nil {
		return "", nil
	}
	return convert.ToValue(detail.Agent.Description), nil
}

func (a *mqlAwsBedrockAgent) foundationModel() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.Agent == nil {
		return "", nil
	}
	return convert.ToValue(detail.Agent.FoundationModel), nil
}

func (a *mqlAwsBedrockAgent) instruction() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.Agent == nil {
		return "", nil
	}
	return convert.ToValue(detail.Agent.Instruction), nil
}

func (a *mqlAwsBedrockAgent) idleSessionTtl() (int64, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if detail == nil || detail.Agent == nil || detail.Agent.IdleSessionTTLInSeconds == nil {
		return 0, nil
	}
	return int64(*detail.Agent.IdleSessionTTLInSeconds), nil
}

func (a *mqlAwsBedrockAgent) agentResourceRoleArn() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.Agent == nil {
		return "", nil
	}
	return convert.ToValue(detail.Agent.AgentResourceRoleArn), nil
}

func (a *mqlAwsBedrockAgent) iamRole() (*mqlAwsIamRole, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.Agent == nil || detail.Agent.AgentResourceRoleArn == nil || *detail.Agent.AgentResourceRoleArn == "" {
		a.IamRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.iam.role",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.Agent.AgentResourceRoleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsBedrockAgent) customerEncryptionKey() (*mqlAwsKmsKey, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.Agent == nil || detail.Agent.CustomerEncryptionKeyArn == nil || *detail.Agent.CustomerEncryptionKeyArn == "" {
		a.CustomerEncryptionKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.kms.key",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.Agent.CustomerEncryptionKeyArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsBedrockAgent) createdAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.Agent == nil {
		return nil, nil
	}
	return detail.Agent.CreatedAt, nil
}

func (a *mqlAwsBedrockAgent) updatedAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.Agent == nil {
		return nil, nil
	}
	return detail.Agent.UpdatedAt, nil
}

func (a *mqlAwsBedrockAgent) actionGroups() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgent(a.cacheRegion)
	ctx := context.Background()
	agentId := a.Id.Data
	draft := "DRAFT"
	res := []any{}
	paginator := bedrockagent.NewListAgentActionGroupsPaginator(svc, &bedrockagent.ListAgentActionGroupsInput{
		AgentId:      &agentId,
		AgentVersion: &draft,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return res, nil
			}
			return nil, err
		}
		summaries, err := convert.JsonToDictSlice(page.ActionGroupSummaries)
		if err != nil {
			return nil, err
		}
		res = append(res, summaries...)
	}
	return res, nil
}

func (a *mqlAwsBedrockAgent) knowledgeBases() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgent(a.cacheRegion)
	ctx := context.Background()
	agentId := a.Id.Data
	draft := "DRAFT"
	res := []any{}
	paginator := bedrockagent.NewListAgentKnowledgeBasesPaginator(svc, &bedrockagent.ListAgentKnowledgeBasesInput{
		AgentId:      &agentId,
		AgentVersion: &draft,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return res, nil
			}
			return nil, err
		}
		summaries, err := convert.JsonToDictSlice(page.AgentKnowledgeBaseSummaries)
		if err != nil {
			return nil, err
		}
		res = append(res, summaries...)
	}
	return res, nil
}

// --- Bedrock Knowledge Bases ---

func (a *mqlAwsBedrock) knowledgeBases() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getKnowledgeBases(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrock) getKnowledgeBases(conn *connection.AwsConnection) []*jobpool.Job {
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

			paginator := bedrockagent.NewListKnowledgeBasesPaginator(svc, &bedrockagent.ListKnowledgeBasesInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS API")
						return res, nil
					}
					if IsServiceNotAvailableInRegionError(err) {
						log.Debug().Str("region", region).Msg("bedrock agents is not available in region")
						return res, nil
					}
					return nil, err
				}

				for _, kb := range page.KnowledgeBaseSummaries {
					compositeID := "aws.bedrock.knowledgeBase/" + region + "/" + convert.ToValue(kb.KnowledgeBaseId)
					mqlKB, err := CreateResource(a.MqlRuntime, "aws.bedrock.knowledgeBase",
						map[string]*llx.RawData{
							"__id":   llx.StringData(compositeID),
							"id":     llx.StringDataPtr(kb.KnowledgeBaseId),
							"name":   llx.StringDataPtr(kb.Name),
							"region": llx.StringData(region),
							"status": llx.StringData(string(kb.Status)),
						})
					if err != nil {
						return nil, err
					}
					mqlKBRes := mqlKB.(*mqlAwsBedrockKnowledgeBase)
					mqlKBRes.cacheRegion = region
					res = append(res, mqlKB)
				}
			}
			res = filterByTags(ctx, conn.Filters.General, res, func(item any) (map[string]any, error) {
				return item.(*mqlAwsBedrockKnowledgeBase).tags()
			})
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

type mqlAwsBedrockKnowledgeBaseInternal struct {
	lazyTags
	cacheRegion string
	detailOnce  sync.Once
	detailErr   error
	detail      *bedrockagent.GetKnowledgeBaseOutput
}

// initAwsBedrockKnowledgeBase resolves a knowledge base from an id plus region,
// or from its ARN, so an agent's attached knowledge bases resolve to populated
// resources. Agent associations carry only the knowledge-base id, which is why
// the id and region pair is the primary lookup. A discovered
// aws-bedrock-knowledgebase asset supplies the ARN instead.
func initAwsBedrockKnowledgeBase(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if len(args) == 0 {
		if assetArn := getAssetIdentifier(runtime, connection.PlatformBedrockKnowledgebase); assetArn != "" {
			args["arn"] = llx.StringData(assetArn)
		}
	}

	var kbId, region string
	if args["id"] != nil && args["region"] != nil {
		kbId, _ = args["id"].Value.(string)
		region, _ = args["region"].Value.(string)
	} else if args["arn"] != nil {
		arnVal, _ := args["arn"].Value.(string)
		var err error
		region, kbId, err = regionAndIdFromArn(arnVal, "bedrock", "knowledge-base")
		if err != nil {
			return nil, nil, err
		}
	} else {
		return nil, nil, errors.New("arn, or id and region, required to fetch bedrock knowledge base")
	}
	if kbId == "" || region == "" {
		return nil, nil, errors.New("arn, or id and region, required to fetch bedrock knowledge base")
	}

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgent(region)
	resp, err := svc.GetKnowledgeBase(context.Background(), &bedrockagent.GetKnowledgeBaseInput{
		KnowledgeBaseId: &kbId,
	})
	if err != nil {
		return nil, nil, err
	}
	if resp == nil || resp.KnowledgeBase == nil {
		return nil, nil, fmt.Errorf("aws.bedrock.knowledgeBase %q not found in %s", kbId, region)
	}

	res, err := CreateResource(runtime, "aws.bedrock.knowledgeBase",
		map[string]*llx.RawData{
			"__id":   llx.StringData("aws.bedrock.knowledgeBase/" + region + "/" + kbId),
			"id":     llx.StringDataPtr(resp.KnowledgeBase.KnowledgeBaseId),
			"name":   llx.StringDataPtr(resp.KnowledgeBase.Name),
			"region": llx.StringData(region),
			"status": llx.StringData(string(resp.KnowledgeBase.Status)),
		})
	if err != nil {
		return nil, nil, err
	}
	mqlKB := res.(*mqlAwsBedrockKnowledgeBase)
	mqlKB.cacheRegion = region
	// Seed the detail the init already fetched so the computed fields do not
	// repeat the GetKnowledgeBase call.
	mqlKB.detailOnce.Do(func() { mqlKB.detail = resp })
	return nil, mqlKB, nil
}

func (a *mqlAwsBedrockKnowledgeBase) id() (string, error) {
	return "aws.bedrock.knowledgeBase/" + a.Region.Data + "/" + a.Id.Data, nil
}

func (a *mqlAwsBedrockKnowledgeBase) fetchDetail() (*bedrockagent.GetKnowledgeBaseOutput, error) {
	a.detailOnce.Do(func() {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.BedrockAgent(a.cacheRegion)
		ctx := context.Background()
		kbId := a.Id.Data
		a.detail, a.detailErr = svc.GetKnowledgeBase(ctx, &bedrockagent.GetKnowledgeBaseInput{KnowledgeBaseId: &kbId})
	})
	return a.detail, a.detailErr
}

func (a *mqlAwsBedrockKnowledgeBase) arn() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.KnowledgeBase == nil {
		return "", nil
	}
	return convert.ToValue(detail.KnowledgeBase.KnowledgeBaseArn), nil
}

func (a *mqlAwsBedrockKnowledgeBase) description() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.KnowledgeBase == nil {
		return "", nil
	}
	return convert.ToValue(detail.KnowledgeBase.Description), nil
}

func (a *mqlAwsBedrockKnowledgeBase) roleArn() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.KnowledgeBase == nil {
		return "", nil
	}
	return convert.ToValue(detail.KnowledgeBase.RoleArn), nil
}

func (a *mqlAwsBedrockKnowledgeBase) iamRole() (*mqlAwsIamRole, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.KnowledgeBase == nil || detail.KnowledgeBase.RoleArn == nil || *detail.KnowledgeBase.RoleArn == "" {
		a.IamRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.iam.role",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.KnowledgeBase.RoleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsBedrockKnowledgeBase) storageConfiguration() (any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.KnowledgeBase == nil {
		return nil, nil
	}
	result, _ := convert.JsonToDict(detail.KnowledgeBase.StorageConfiguration)
	return result, nil
}

func (a *mqlAwsBedrockKnowledgeBase) knowledgeBaseConfiguration() (any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.KnowledgeBase == nil {
		return nil, nil
	}
	result, _ := convert.JsonToDict(detail.KnowledgeBase.KnowledgeBaseConfiguration)
	return result, nil
}

func (a *mqlAwsBedrockKnowledgeBase) createdAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.KnowledgeBase == nil {
		return nil, nil
	}
	return detail.KnowledgeBase.CreatedAt, nil
}

func (a *mqlAwsBedrockKnowledgeBase) updatedAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.KnowledgeBase == nil {
		return nil, nil
	}
	return detail.KnowledgeBase.UpdatedAt, nil
}

func (a *mqlAwsBedrockKnowledgeBase) metadataConfigurations() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.KnowledgeBase == nil {
		return []any{}, nil
	}
	return bedrockKnowledgeBaseMetadataConfigurations(detail.KnowledgeBase.MetadataConfigurations), nil
}

// bedrockKnowledgeBaseMetadataConfigurations turns the knowledge base's custom
// metadata field declarations into dicts, mapping the two-state searchability
// enum to a bool.
func bedrockKnowledgeBaseMetadataConfigurations(cfgs []bedrockagenttypes.MetadataConfiguration) []any {
	res := make([]any, 0, len(cfgs))
	for _, c := range cfgs {
		res = append(res, map[string]any{
			"name":       convert.ToValue(c.Name),
			"type":       string(c.Type),
			"searchable": c.Searchability == bedrockagenttypes.SearchableStatusEnabled,
		})
	}
	return res
}

func (a *mqlAwsBedrockKnowledgeBase) userContextModeForRetrieval() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.KnowledgeBase == nil || detail.KnowledgeBase.UserContextModeForRetrieval == "" {
		a.UserContextModeForRetrieval.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(detail.KnowledgeBase.UserContextModeForRetrieval), nil
}

func (a *mqlAwsBedrockKnowledgeBase) trustedIdentityProviderArns() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.KnowledgeBase == nil {
		return []any{}, nil
	}
	providers, _ := bedrockTrustedIdentitySourceArns(detail.KnowledgeBase.TrustedIdentitySources)
	return providers, nil
}

func (a *mqlAwsBedrockKnowledgeBase) trustedIdentityStoreArns() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.KnowledgeBase == nil {
		return []any{}, nil
	}
	_, stores := bedrockTrustedIdentitySourceArns(detail.KnowledgeBase.TrustedIdentitySources)
	return stores, nil
}

// bedrockTrustedIdentitySourceArns splits a knowledge base's trusted identity
// sources into identity provider ARNs and identity store ARNs. Each source is
// a union holding exactly one of the two; unknown members are skipped.
func bedrockTrustedIdentitySourceArns(srcs []bedrockagenttypes.TrustedIdentitySource) (providers []any, stores []any) {
	providers = []any{}
	stores = []any{}
	for _, src := range srcs {
		switch v := src.(type) {
		case *bedrockagenttypes.TrustedIdentitySourceMemberIdentityProviderArn:
			if v.Value != "" {
				providers = append(providers, v.Value)
			}
		case *bedrockagenttypes.TrustedIdentitySourceMemberIdentityStoreArn:
			if v.Value != "" {
				stores = append(stores, v.Value)
			}
		}
	}
	return providers, stores
}

func (a *mqlAwsBedrockKnowledgeBase) dataSources() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgent(a.cacheRegion)
	ctx := context.Background()
	kbId := a.Id.Data
	res := []any{}
	paginator := bedrockagent.NewListDataSourcesPaginator(svc, &bedrockagent.ListDataSourcesInput{
		KnowledgeBaseId: &kbId,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return res, nil
			}
			return nil, err
		}
		summaries, err := convert.JsonToDictSlice(page.DataSourceSummaries)
		if err != nil {
			return nil, err
		}
		res = append(res, summaries...)
	}
	return res, nil
}

// --- Bedrock Flows ---

func (a *mqlAwsBedrock) flows() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getFlows(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrock) getFlows(conn *connection.AwsConnection) []*jobpool.Job {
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

			paginator := bedrockagent.NewListFlowsPaginator(svc, &bedrockagent.ListFlowsInput{})
			for paginator.HasMorePages() {
				page, err := paginator.NextPage(ctx)
				if err != nil {
					if Is400AccessDeniedError(err) {
						log.Warn().Str("region", region).Msg("error accessing region for AWS API")
						return res, nil
					}
					if IsServiceNotAvailableInRegionError(err) {
						log.Debug().Str("region", region).Msg("bedrock agents is not available in region")
						return res, nil
					}
					return nil, err
				}

				for _, fl := range page.FlowSummaries {
					mqlFL, err := newMqlBedrockFlow(a.MqlRuntime, fl, region)
					if err != nil {
						return nil, err
					}
					res = append(res, mqlFL)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func newMqlBedrockFlow(runtime *plugin.Runtime, fl bedrockagenttypes.FlowSummary, region string) (*mqlAwsBedrockFlow, error) {
	res, err := CreateResource(runtime, "aws.bedrock.flow",
		map[string]*llx.RawData{
			"__id":      llx.StringDataPtr(fl.Arn),
			"id":        llx.StringDataPtr(fl.Id),
			"arn":       llx.StringDataPtr(fl.Arn),
			"name":      llx.StringDataPtr(fl.Name),
			"region":    llx.StringData(region),
			"status":    llx.StringData(string(fl.Status)),
			"createdAt": llx.TimeDataPtr(fl.CreatedAt),
			"updatedAt": llx.TimeDataPtr(fl.UpdatedAt),
		})
	if err != nil {
		return nil, err
	}
	mqlFL := res.(*mqlAwsBedrockFlow)
	mqlFL.cacheRegion = region
	return mqlFL, nil
}

type mqlAwsBedrockFlowInternal struct {
	lazyTags
	cacheRegion string
	detailOnce  sync.Once
	detailErr   error
	detail      *bedrockagent.GetFlowOutput
}

func (a *mqlAwsBedrockFlow) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsBedrockFlow) fetchDetail() (*bedrockagent.GetFlowOutput, error) {
	a.detailOnce.Do(func() {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.BedrockAgent(a.cacheRegion)
		ctx := context.Background()
		flowId := a.Id.Data
		a.detail, a.detailErr = svc.GetFlow(ctx, &bedrockagent.GetFlowInput{FlowIdentifier: &flowId})
	})
	return a.detail, a.detailErr
}

func (a *mqlAwsBedrockFlow) version() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return convert.ToValue(detail.Version), nil
}

func (a *mqlAwsBedrockFlow) description() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return convert.ToValue(detail.Description), nil
}

func (a *mqlAwsBedrockFlow) executionRoleArn() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return convert.ToValue(detail.ExecutionRoleArn), nil
}

func (a *mqlAwsBedrockFlow) iamRole() (*mqlAwsIamRole, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.ExecutionRoleArn == nil || *detail.ExecutionRoleArn == "" {
		a.IamRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.iam.role",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.ExecutionRoleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsBedrockFlow) customerEncryptionKey() (*mqlAwsKmsKey, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.CustomerEncryptionKeyArn == nil || *detail.CustomerEncryptionKeyArn == "" {
		a.CustomerEncryptionKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.kms.key",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.CustomerEncryptionKeyArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

// --- Bedrock Evaluation Jobs ---

func (a *mqlAwsBedrock) evaluationJobs() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getEvaluationJobs(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrock) getEvaluationJobs(conn *connection.AwsConnection) []*jobpool.Job {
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

			paginator := bedrock.NewListEvaluationJobsPaginator(svc, &bedrock.ListEvaluationJobsInput{})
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

				for _, j := range page.JobSummaries {
					mqlJob, err := newMqlBedrockEvaluationJob(a.MqlRuntime, j, region)
					if err != nil {
						return nil, err
					}
					res = append(res, mqlJob)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func newMqlBedrockEvaluationJob(runtime *plugin.Runtime, j bedrocktypes.EvaluationSummary, region string) (*mqlAwsBedrockEvaluationJob, error) {
	modelIds := []any{}
	if j.InferenceConfigSummary != nil {
		if j.InferenceConfigSummary.ModelConfigSummary != nil {
			for _, id := range j.InferenceConfigSummary.ModelConfigSummary.BedrockModelIdentifiers {
				modelIds = append(modelIds, id)
			}
			for _, id := range j.InferenceConfigSummary.ModelConfigSummary.PrecomputedInferenceSourceIdentifiers {
				modelIds = append(modelIds, id)
			}
		}
		if j.InferenceConfigSummary.RagConfigSummary != nil {
			for _, id := range j.InferenceConfigSummary.RagConfigSummary.BedrockKnowledgeBaseIdentifiers {
				modelIds = append(modelIds, id)
			}
			for _, id := range j.InferenceConfigSummary.RagConfigSummary.PrecomputedRagSourceIdentifiers {
				modelIds = append(modelIds, id)
			}
		}
	}
	res, err := CreateResource(runtime, "aws.bedrock.evaluationJob",
		map[string]*llx.RawData{
			"__id":             llx.StringDataPtr(j.JobArn),
			"jobArn":           llx.StringDataPtr(j.JobArn),
			"jobName":          llx.StringDataPtr(j.JobName),
			"region":           llx.StringData(region),
			"status":           llx.StringData(string(j.Status)),
			"jobType":          llx.StringData(string(j.JobType)),
			"applicationType":  llx.StringData(string(j.ApplicationType)),
			"modelIdentifiers": llx.ArrayData(modelIds, types.String),
			"createdAt":        llx.TimeDataPtr(j.CreationTime),
		})
	if err != nil {
		return nil, err
	}
	mqlJob := res.(*mqlAwsBedrockEvaluationJob)
	mqlJob.cacheRegion = region
	return mqlJob, nil
}

type mqlAwsBedrockEvaluationJobInternal struct {
	cacheRegion string
	detailOnce  sync.Once
	detailErr   error
	detail      *bedrock.GetEvaluationJobOutput
}

func (a *mqlAwsBedrockEvaluationJob) id() (string, error) {
	return a.JobArn.Data, nil
}

func (a *mqlAwsBedrockEvaluationJob) fetchDetail() (*bedrock.GetEvaluationJobOutput, error) {
	a.detailOnce.Do(func() {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.Bedrock(a.cacheRegion)
		ctx := context.Background()
		jobArn := a.JobArn.Data
		a.detail, a.detailErr = svc.GetEvaluationJob(ctx, &bedrock.GetEvaluationJobInput{JobIdentifier: &jobArn})
	})
	return a.detail, a.detailErr
}

func (a *mqlAwsBedrockEvaluationJob) roleArn() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return convert.ToValue(detail.RoleArn), nil
}

func (a *mqlAwsBedrockEvaluationJob) iamRole() (*mqlAwsIamRole, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.RoleArn == nil || *detail.RoleArn == "" {
		a.IamRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.iam.role",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.RoleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsBedrockEvaluationJob) customerEncryptionKey() (*mqlAwsKmsKey, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.CustomerEncryptionKeyId == nil || *detail.CustomerEncryptionKeyId == "" {
		a.CustomerEncryptionKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.kms.key",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.CustomerEncryptionKeyId)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsBedrockEvaluationJob) jobDescription() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return convert.ToValue(detail.JobDescription), nil
}

// --- Bedrock Model Import Jobs ---

func (a *mqlAwsBedrock) modelImportJobs() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getModelImportJobs(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrock) getModelImportJobs(conn *connection.AwsConnection) []*jobpool.Job {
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

			paginator := bedrock.NewListModelImportJobsPaginator(svc, &bedrock.ListModelImportJobsInput{})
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

				for _, j := range page.ModelImportJobSummaries {
					mqlJob, err := CreateResource(a.MqlRuntime, "aws.bedrock.modelImportJob",
						map[string]*llx.RawData{
							"__id":             llx.StringDataPtr(j.JobArn),
							"jobArn":           llx.StringDataPtr(j.JobArn),
							"jobName":          llx.StringDataPtr(j.JobName),
							"region":           llx.StringData(region),
							"status":           llx.StringData(string(j.Status)),
							"importedModelArn": llx.StringDataPtr(j.ImportedModelArn),
							"createdAt":        llx.TimeDataPtr(j.CreationTime),
							"lastModifiedTime": llx.TimeDataPtr(j.LastModifiedTime),
							"endTime":          llx.TimeDataPtr(j.EndTime),
						})
					if err != nil {
						return nil, err
					}
					mqlJobRes := mqlJob.(*mqlAwsBedrockModelImportJob)
					mqlJobRes.cacheRegion = region
					res = append(res, mqlJob)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

type mqlAwsBedrockModelImportJobInternal struct {
	cacheRegion string
	detailOnce  sync.Once
	detailErr   error
	detail      *bedrock.GetModelImportJobOutput
}

func (a *mqlAwsBedrockModelImportJob) id() (string, error) {
	return a.JobArn.Data, nil
}

func (a *mqlAwsBedrockModelImportJob) fetchDetail() (*bedrock.GetModelImportJobOutput, error) {
	a.detailOnce.Do(func() {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.Bedrock(a.cacheRegion)
		ctx := context.Background()
		jobArn := a.JobArn.Data
		a.detail, a.detailErr = svc.GetModelImportJob(ctx, &bedrock.GetModelImportJobInput{JobIdentifier: &jobArn})
	})
	return a.detail, a.detailErr
}

func (a *mqlAwsBedrockModelImportJob) modelDataSource() (any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return nil, nil
	}
	result, _ := convert.JsonToDict(detail.ModelDataSource)
	return result, nil
}

func (a *mqlAwsBedrockModelImportJob) roleArn() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return convert.ToValue(detail.RoleArn), nil
}

func (a *mqlAwsBedrockModelImportJob) iamRole() (*mqlAwsIamRole, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.RoleArn == nil || *detail.RoleArn == "" {
		a.IamRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.iam.role",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.RoleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsBedrockModelImportJob) customerEncryptionKey() (*mqlAwsKmsKey, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.ImportedModelKmsKeyArn == nil || *detail.ImportedModelKmsKeyArn == "" {
		a.CustomerEncryptionKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.kms.key",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.ImportedModelKmsKeyArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

// modelImportJobVpcIds returns the subnet and security group IDs of a
// model-import job, or nil slices when the job does not run in a VPC.
func modelImportJobVpcIds(detail *bedrock.GetModelImportJobOutput) ([]string, []string) {
	if detail == nil || detail.VpcConfig == nil {
		return nil, nil
	}
	return detail.VpcConfig.SubnetIds, detail.VpcConfig.SecurityGroupIds
}

func (a *mqlAwsBedrockModelImportJob) vpc() (*mqlAwsVpc, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	subnetIds, _ := modelImportJobVpcIds(detail)
	return awsResolveVpcFromSubnets(a.MqlRuntime, a.cacheRegion, subnetIds, &a.Vpc)
}

func (a *mqlAwsBedrockModelImportJob) subnets() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	subnetIds, _ := modelImportJobVpcIds(detail)
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return resolveSubnetRefs(a.MqlRuntime, a.cacheRegion, conn.AccountId(), subnetIds), nil
}

func (a *mqlAwsBedrockModelImportJob) securityGroups() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	_, sgIds := modelImportJobVpcIds(detail)
	sgs, err := awsSecurityGroupRefs(a.MqlRuntime, a.cacheRegion, sgIds)
	if err != nil {
		return nil, err
	}
	if sgs == nil {
		return []any{}, nil
	}
	return sgs, nil
}

// --- Bedrock Batch Inference Jobs ---

func (a *mqlAwsBedrock) batchInferenceJobs() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getBatchInferenceJobs(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrock) getBatchInferenceJobs(conn *connection.AwsConnection) []*jobpool.Job {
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

			paginator := bedrock.NewListModelInvocationJobsPaginator(svc, &bedrock.ListModelInvocationJobsInput{})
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

				for _, j := range page.InvocationJobSummaries {
					inputCfg, _ := convert.JsonToDict(j.InputDataConfig)
					outputCfg, _ := convert.JsonToDict(j.OutputDataConfig)

					mqlJob, err := CreateResource(a.MqlRuntime, "aws.bedrock.batchInferenceJob",
						map[string]*llx.RawData{
							"__id":                   llx.StringDataPtr(j.JobArn),
							"jobArn":                 llx.StringDataPtr(j.JobArn),
							"jobName":                llx.StringDataPtr(j.JobName),
							"region":                 llx.StringData(region),
							"modelId":                llx.StringDataPtr(j.ModelId),
							"status":                 llx.StringData(string(j.Status)),
							"inputDataConfig":        llx.DictData(inputCfg),
							"outputDataConfig":       llx.DictData(outputCfg),
							"submitTime":             llx.TimeDataPtr(j.SubmitTime),
							"lastModifiedTime":       llx.TimeDataPtr(j.LastModifiedTime),
							"endTime":                llx.TimeDataPtr(j.EndTime),
							"timeoutDurationInHours": llx.IntData(int64(convert.ToValue(j.TimeoutDurationInHours))),
						})
					if err != nil {
						return nil, err
					}
					mqlBatchJob := mqlJob.(*mqlAwsBedrockBatchInferenceJob)
					mqlBatchJob.cacheRoleArn = convert.ToValue(j.RoleArn)
					mqlBatchJob.cacheLocations = batchInferenceJobLocationsFrom(j.InputDataConfig, j.OutputDataConfig)
					if j.VpcConfig != nil {
						mqlBatchJob.cacheSubnetIds = j.VpcConfig.SubnetIds
						mqlBatchJob.cacheSecurityGroupIds = j.VpcConfig.SecurityGroupIds
					}
					res = append(res, mqlJob)
				}
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

func (a *mqlAwsBedrockBatchInferenceJob) id() (string, error) {
	return a.JobArn.Data, nil
}

func (a *mqlAwsBedrockBatchInferenceJob) iamRole() (*mqlAwsIamRole, error) {
	roleArn := a.cacheRoleArn
	if roleArn == "" {
		a.IamRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.iam.role",
		map[string]*llx.RawData{"arn": llx.StringData(roleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

// bedrockResourcePolicyJSON fetches the resource-based policy document for a
// Bedrock resource identified by its ARN, as the answer of field. A resource
// with no policy attached has an empty policy. A refused read is null or an
// error, never an empty policy: the policy may well grant access.
func bedrockResourcePolicyJSON(runtime *plugin.Runtime, region, arn string, field *plugin.TValue[string]) (string, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.Bedrock(region)
	resp, err := svc.GetResourcePolicy(context.Background(), &bedrock.GetResourcePolicyInput{ResourceArn: &arn})
	if err != nil {
		// A resource with no attached policy, or a resource type that does not
		// support resource-based policies at all (system-defined inference
		// profiles return ValidationException "operation is not recognized"),
		// simply has no policy to report - degrade to empty rather than failing
		// the whole collection.
		if isResourceNotFoundError(err) || isOperationNotSupportedError(err) {
			return "", nil
		}
		if Is400AccessDeniedError(err) {
			return refusedRead(err, "bedrock:GetResourcePolicy", field)
		}
		return "", err
	}
	return convert.ToValue(resp.ResourcePolicy), nil
}

func (a *mqlAwsBedrockCustomModel) resourcePolicy() (string, error) {
	return bedrockResourcePolicyJSON(a.MqlRuntime, a.Region.Data, a.ModelArn.Data, &a.ResourcePolicy)
}

func (a *mqlAwsBedrockCustomModel) policyStatements() ([]any, error) {
	policy := a.GetResourcePolicy()
	if policy.Error != nil {
		return nil, policy.Error
	}
	if policyUnread(policy) {
		a.PolicyStatements.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newPolicyStatementResources(a.MqlRuntime, a.ModelArn.Data, policy.Data)
}

func (a *mqlAwsBedrockCustomModel) isPublic() (bool, error) {
	return resourceIsPublicOrUnknown(a.GetPolicyStatements(), &a.IsPublic)
}

// hasWildcardPolicy reports whether the policy grants a wildcard principal
// access without a source-scoping condition. isPublic is its deprecated name.
func (a *mqlAwsBedrockCustomModel) hasWildcardPolicy() (bool, error) {
	return resourceIsPublicOrUnknown(a.GetPolicyStatements(), &a.HasWildcardPolicy)
}

// externalAccountPrincipals lists the accounts other than the custom model's own
// that the policy names as principals. It is null when policyStatements is,
// which is the policy nobody was allowed to read.
func (a *mqlAwsBedrockCustomModel) externalAccountPrincipals() ([]any, error) {
	return resourceExternalAccountPrincipals(a.GetPolicyStatements(), &a.ExternalAccountPrincipals, a.ModelArn.Data)
}

// resourcePolicy is always empty: GetResourcePolicy accepts only custom
// model, guardrail and knowledge base ARNs, so it is not called.
func (a *mqlAwsBedrockImportedModel) resourcePolicy() (string, error) {
	return "", nil
}

// policyStatements, isPublic and hasWildcardPolicy are always empty or
// false for the same reason as resourcePolicy.
func (a *mqlAwsBedrockImportedModel) policyStatements() ([]any, error) {
	return []any{}, nil
}

func (a *mqlAwsBedrockImportedModel) isPublic() (bool, error) {
	return false, nil
}

func (a *mqlAwsBedrockImportedModel) hasWildcardPolicy() (bool, error) {
	return false, nil
}

// resourcePolicy is always empty: GetResourcePolicy accepts only custom
// model, guardrail and knowledge base ARNs, so it is not called.
func (a *mqlAwsBedrockEvaluationJob) resourcePolicy() (string, error) {
	return "", nil
}

// policyStatements, isPublic and hasWildcardPolicy are always empty or
// false for the same reason as resourcePolicy.
func (a *mqlAwsBedrockEvaluationJob) policyStatements() ([]any, error) {
	return []any{}, nil
}

func (a *mqlAwsBedrockEvaluationJob) isPublic() (bool, error) {
	return false, nil
}

func (a *mqlAwsBedrockEvaluationJob) hasWildcardPolicy() (bool, error) {
	return false, nil
}

// resourcePolicy is always empty: GetResourcePolicy accepts only custom
// model, guardrail and knowledge base ARNs, so it is not called.
func (a *mqlAwsBedrockInferenceProfile) resourcePolicy() (string, error) {
	return "", nil
}

// policyStatements, isPublic and hasWildcardPolicy are always empty or
// false for the same reason as resourcePolicy.
func (a *mqlAwsBedrockInferenceProfile) policyStatements() ([]any, error) {
	return []any{}, nil
}

func (a *mqlAwsBedrockInferenceProfile) isPublic() (bool, error) {
	return false, nil
}

func (a *mqlAwsBedrockInferenceProfile) hasWildcardPolicy() (bool, error) {
	return false, nil
}

type mqlAwsBedrockProvisionedModelThroughputInternal struct {
	cacheFoundationModelArn string
}

type mqlAwsBedrockBatchInferenceJobInternal struct {
	cacheRoleArn          string
	cacheLocations        batchInferenceJobLocations
	cacheSubnetIds        []string
	cacheSecurityGroupIds []string
	detailFetched         atomic.Bool
	detailLock            sync.Mutex
	detail                *bedrock.GetModelInvocationJobOutput
}

// fetchDetail reads the job with GetModelInvocationJob. The list summaries do
// not carry the failure message, so it is read from the job itself.
func (a *mqlAwsBedrockBatchInferenceJob) fetchDetail() (*bedrock.GetModelInvocationJobOutput, error) {
	if a.detailFetched.Load() {
		return a.detail, nil
	}
	a.detailLock.Lock()
	defer a.detailLock.Unlock()
	if a.detailFetched.Load() {
		return a.detail, nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Bedrock(a.Region.Data)
	jobArn := a.JobArn.Data
	resp, err := svc.GetModelInvocationJob(context.Background(), &bedrock.GetModelInvocationJobInput{
		JobIdentifier: &jobArn,
	})
	if err != nil {
		return nil, err
	}
	a.detail = resp
	a.detailFetched.Store(true)
	return resp, nil
}

func (a *mqlAwsBedrockBatchInferenceJob) message() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		if Is400AccessDeniedError(err) {
			if plugin.StructuredErrors() {
				return "", llx.Forbidden(err, llx.WithPermissions("bedrock:GetModelInvocationJob"))
			}
			a.Message.State = plugin.StateIsSet | plugin.StateIsNull
			return "", nil
		}
		return "", err
	}
	if detail == nil || detail.Message == nil {
		a.Message.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *detail.Message, nil
}

// batchInferenceJobLocations holds the S3 locations and output encryption key
// of a batch inference job. Each value is empty when the job's configuration
// does not set it.
type batchInferenceJobLocations struct {
	inputS3Uri     string
	outputS3Uri    string
	outputKmsKeyId string
}

func batchInferenceJobLocationsFrom(in bedrocktypes.ModelInvocationJobInputDataConfig, out bedrocktypes.ModelInvocationJobOutputDataConfig) batchInferenceJobLocations {
	loc := batchInferenceJobLocations{}
	if s3In, ok := in.(*bedrocktypes.ModelInvocationJobInputDataConfigMemberS3InputDataConfig); ok {
		loc.inputS3Uri = convert.ToValue(s3In.Value.S3Uri)
	}
	if s3Out, ok := out.(*bedrocktypes.ModelInvocationJobOutputDataConfigMemberS3OutputDataConfig); ok {
		loc.outputS3Uri = convert.ToValue(s3Out.Value.S3Uri)
		loc.outputKmsKeyId = convert.ToValue(s3Out.Value.S3EncryptionKeyId)
	}
	return loc
}

func (a *mqlAwsBedrockBatchInferenceJob) vpc() (*mqlAwsVpc, error) {
	return awsResolveVpcFromSubnets(a.MqlRuntime, a.Region.Data, a.cacheSubnetIds, &a.Vpc)
}

func (a *mqlAwsBedrockBatchInferenceJob) subnets() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return resolveSubnetRefs(a.MqlRuntime, a.Region.Data, conn.AccountId(), a.cacheSubnetIds), nil
}

func (a *mqlAwsBedrockBatchInferenceJob) securityGroups() ([]any, error) {
	sgs, err := awsSecurityGroupRefs(a.MqlRuntime, a.Region.Data, a.cacheSecurityGroupIds)
	if err != nil {
		return nil, err
	}
	if sgs == nil {
		return []any{}, nil
	}
	return sgs, nil
}

func (a *mqlAwsBedrockBatchInferenceJob) kmsKey() (*mqlAwsKmsKey, error) {
	keyId := a.cacheLocations.outputKmsKeyId
	if keyId == "" {
		a.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	// The key may be given as a key ID, alias, or ARN; the region resolves the
	// first two.
	res, err := NewResource(a.MqlRuntime, "aws.kms.key", map[string]*llx.RawData{
		"arn":    llx.StringData(keyId),
		"region": llx.StringData(a.Region.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsBedrockBatchInferenceJob) inputDataBucket() (*mqlAwsS3Bucket, error) {
	return s3BucketRefFromUri(a.MqlRuntime, a.cacheLocations.inputS3Uri, &a.InputDataBucket)
}

func (a *mqlAwsBedrockBatchInferenceJob) outputDataBucket() (*mqlAwsS3Bucket, error) {
	return s3BucketRefFromUri(a.MqlRuntime, a.cacheLocations.outputS3Uri, &a.OutputDataBucket)
}

func (a *mqlAwsBedrockGuardrail) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return bedrockTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockAdvancedPromptOptimizationJob) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return bedrockTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockAgent) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		arn := a.GetArn()
		if arn.Error != nil {
			return nil, arn.Error
		}
		return bedrockAgentTags(a.MqlRuntime, a.Region.Data, arn.Data)
	})
}

func (a *mqlAwsBedrockKnowledgeBase) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		arn := a.GetArn()
		if arn.Error != nil {
			return nil, arn.Error
		}
		return bedrockAgentTags(a.MqlRuntime, a.Region.Data, arn.Data)
	})
}

func (a *mqlAwsBedrockFlow) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return bedrockAgentTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

// bedrockTags reads the tags of a resource owned by the Bedrock control plane
// (guardrails, inference profiles, imported models, prompt optimization jobs).
func bedrockTags(runtime *plugin.Runtime, region, resourceArn string) (map[string]any, error) {
	if resourceArn == "" {
		return nil, errTagsUnreadable
	}
	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.Bedrock(region)
	resp, err := svc.ListTagsForResource(context.Background(), &bedrock.ListTagsForResourceInput{ResourceARN: &resourceArn})
	if err != nil {
		if Is400AccessDeniedError(err) {
			if plugin.StructuredErrors() {
				return nil, llx.Forbidden(err, llx.WithPermissions("bedrock:ListTagsForResource"))
			}
			return nil, errTagsUnreadable
		}
		return nil, err
	}
	return tagsToMap(resp.Tags, func(t bedrocktypes.Tag) *string { return t.Key }, func(t bedrocktypes.Tag) *string { return t.Value }), nil
}

// bedrockAgentTags reads the tags of a resource owned by the Bedrock Agents API
// (agents, agent aliases, knowledge bases, flows, prompts).
func bedrockAgentTags(runtime *plugin.Runtime, region, resourceArn string) (map[string]any, error) {
	if resourceArn == "" {
		return nil, errTagsUnreadable
	}
	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgent(region)
	resp, err := svc.ListTagsForResource(context.Background(), &bedrockagent.ListTagsForResourceInput{ResourceArn: &resourceArn})
	if err != nil {
		if Is400AccessDeniedError(err) {
			if plugin.StructuredErrors() {
				return nil, llx.Forbidden(err, llx.WithPermissions("bedrock:ListTagsForResource"))
			}
			return nil, errTagsUnreadable
		}
		return nil, err
	}
	return toInterfaceMap(resp.Tags), nil
}
