// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol"
	bacctypes "github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// --- AgentCore namespace ---

func (a *mqlAwsBedrock) agentCore() (*mqlAwsBedrockAgentCore, error) {
	res, err := CreateResource(a.MqlRuntime, "aws.bedrock.agentCore", map[string]*llx.RawData{
		"__id": llx.StringData("aws.bedrock.agentCore"),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsBedrockAgentCore), nil
}

func (a *mqlAwsBedrockAgentCore) id() (string, error) {
	return "aws.bedrock.agentCore", nil
}

// collectJobs runs a region-fanned job pool and flattens the []any results.
func (a *mqlAwsBedrockAgentCore) collectJobs(jobs []*jobpool.Job) ([]any, error) {
	poolOfJobs := jobpool.CreatePool(jobs, 5)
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

// agentCoreRegionTasks builds one job per region, invoking fn with a
// region-scoped context. Region/permission issues are logged and skipped so a
// single inaccessible region doesn't fail the whole query.
func (a *mqlAwsBedrockAgentCore) agentCoreRegionTasks(conn *connection.AwsConnection, fn func(ctx context.Context, region string) ([]any, error)) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)
	regions, err := conn.Regions()
	if err != nil {
		return []*jobpool.Job{{Err: err}}
	}
	for _, region := range regions {
		f := func() (jobpool.JobResult, error) {
			ctx := context.Background()
			res, err := fn(ctx, region)
			if err != nil {
				if Is400AccessDeniedError(err) {
					log.Warn().Str("region", region).Msg("error accessing region for AWS AgentCore API")
					return []any{}, nil
				}
				if IsServiceNotAvailableInRegionError(err) {
					log.Debug().Str("region", region).Msg("bedrock agentcore is not available in region")
					return []any{}, nil
				}
				return nil, err
			}
			return jobpool.JobResult(res), nil
		}
		tasks = append(tasks, jobpool.NewJob(f))
	}
	return tasks
}

// agentCoreListError decides what a per-resource sub-list returns when its
// list call fails. A nil result means the call was refused and structured
// errors are off: the caller returns the items read so far, as in v13. Any
// other result is the error to return. Region fan-out loops don't use this,
// a refused region there is skipped (ADR 046 §8).
func agentCoreListError(err error, permission string) error {
	if Is400AccessDeniedError(err) {
		if !plugin.StructuredErrors() {
			return nil
		}
		return llx.Forbidden(err, llx.WithPermissions(permission))
	}
	return err
}

// --- Gateways ---

func (a *mqlAwsBedrockAgentCore) gateways() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return a.collectJobs(a.agentCoreRegionTasks(conn, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.BedrockAgentCoreControl(region)
		res := []any{}
		paginator := bedrockagentcorecontrol.NewListGatewaysPaginator(svc, &bedrockagentcorecontrol.ListGatewaysInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, gw := range page.Items {
				gatewayId := convert.ToValue(gw.GatewayId)
				mqlGw, err := CreateResource(a.MqlRuntime, "aws.bedrock.agentCore.gateway", map[string]*llx.RawData{
					"__id":           llx.StringData(region + "/" + gatewayId),
					"name":           llx.StringDataPtr(gw.Name),
					"region":         llx.StringData(region),
					"status":         llx.StringData(string(gw.Status)),
					"description":    llx.StringDataPtr(gw.Description),
					"protocolType":   llx.StringData(string(gw.ProtocolType)),
					"authorizerType": llx.StringData(string(gw.AuthorizerType)),
					"createdAt":      llx.TimeDataPtr(gw.CreatedAt),
					"updatedAt":      llx.TimeDataPtr(gw.UpdatedAt),
				})
				if err != nil {
					return nil, err
				}
				mqlGwRes := mqlGw.(*mqlAwsBedrockAgentCoreGateway)
				mqlGwRes.cacheRegion = region
				mqlGwRes.cacheGatewayId = gatewayId
				res = append(res, mqlGwRes)
			}
		}
		return filterByTags(ctx, conn.Filters.General, res, func(item any) (map[string]any, error) {
			return item.(*mqlAwsBedrockAgentCoreGateway).tags()
		}), nil
	}))
}

// initAwsBedrockAgentCoreGateway resolves a single gateway from its ARN, which
// is how a discovered aws-bedrock-agentcore-gateway asset is scanned. It reads
// the gateway with one GetGateway call and keeps that response as the
// gateway's detail, so the fields it backs need no second call.
func initAwsBedrockAgentCoreGateway(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if len(args) == 0 {
		if assetArn := getAssetIdentifier(runtime, connection.PlatformBedrockAgentcoreGateway); assetArn != "" {
			args["arn"] = llx.StringData(assetArn)
		}
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch aws.bedrock.agentCore.gateway")
	}
	arnVal, ok := args["arn"].Value.(string)
	if !ok {
		return nil, nil, errors.New("wrong type for 'arn' in aws.bedrock.agentCore.gateway initialization, it must be a string")
	}
	region, gatewayId, err := regionAndIdFromArn(arnVal, "bedrock-agentcore", "gateway")
	if err != nil {
		return nil, nil, err
	}

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(region)
	detail, err := svc.GetGateway(context.Background(), &bedrockagentcorecontrol.GetGatewayInput{GatewayIdentifier: &gatewayId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, nil, llx.Forbidden(err, llx.WithPermissions("bedrock-agentcore:GetGateway"))
		}
		return nil, nil, err
	}

	resource, err := CreateResource(runtime, ResourceAwsBedrockAgentCoreGateway, map[string]*llx.RawData{
		"__id":           llx.StringData(region + "/" + gatewayId),
		"name":           llx.StringDataPtr(detail.Name),
		"region":         llx.StringData(region),
		"status":         llx.StringData(string(detail.Status)),
		"description":    llx.StringDataPtr(detail.Description),
		"protocolType":   llx.StringData(string(detail.ProtocolType)),
		"authorizerType": llx.StringData(string(detail.AuthorizerType)),
		"createdAt":      llx.TimeDataPtr(detail.CreatedAt),
		"updatedAt":      llx.TimeDataPtr(detail.UpdatedAt),
	})
	if err != nil {
		return nil, nil, err
	}

	mqlGw := resource.(*mqlAwsBedrockAgentCoreGateway)
	// CreateResource hands back the cached gateway when a list already built
	// it; keep whatever detail that one fetched.
	mqlGw.fetchLock.Lock()
	defer mqlGw.fetchLock.Unlock()
	if !mqlGw.fetched {
		mqlGw.cacheRegion = region
		mqlGw.cacheGatewayId = gatewayId
		mqlGw.detail = detail
		mqlGw.fetched = true
	}
	return nil, mqlGw, nil
}

type mqlAwsBedrockAgentCoreGatewayInternal struct {
	lazyTags
	agentCorePolicyCache
	cacheRegion    string
	cacheGatewayId string
	fetchLock      sync.Mutex
	fetched        bool
	detail         *bedrockagentcorecontrol.GetGatewayOutput
}

func (a *mqlAwsBedrockAgentCoreGateway) id() (string, error) {
	return a.Region.Data + "/" + a.cacheGatewayId, nil
}

func (a *mqlAwsBedrockAgentCoreGateway) fetchDetail() (*bedrockagentcorecontrol.GetGatewayOutput, error) {
	if a.fetched {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(a.cacheRegion)
	ctx := context.Background()
	gatewayId := a.cacheGatewayId
	detail, err := svc.GetGateway(ctx, &bedrockagentcorecontrol.GetGatewayInput{GatewayIdentifier: &gatewayId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("bedrock-agentcore:GetGateway"))
		}
		return nil, err
	}
	a.detail = detail
	a.fetched = true
	return a.detail, nil
}

func (a *mqlAwsBedrockAgentCoreGateway) arn() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return convert.ToValue(detail.GatewayArn), nil
}

func (a *mqlAwsBedrockAgentCoreGateway) gatewayUrl() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return convert.ToValue(detail.GatewayUrl), nil
}

func (a *mqlAwsBedrockAgentCoreGateway) roleArn() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return convert.ToValue(detail.RoleArn), nil
}

func (a *mqlAwsBedrockAgentCoreGateway) iamRole() (*mqlAwsIamRole, error) {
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

func (a *mqlAwsBedrockAgentCoreGateway) kmsKey() (*mqlAwsKmsKey, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.KmsKeyArn == nil || *detail.KmsKeyArn == "" {
		a.KmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.kms.key",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.KmsKeyArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsBedrockAgentCoreGateway) workloadIdentityArn() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.WorkloadIdentityDetails == nil {
		return "", nil
	}
	return convert.ToValue(detail.WorkloadIdentityDetails.WorkloadIdentityArn), nil
}

func (a *mqlAwsBedrockAgentCoreGateway) workloadIdentityTemplate() (*mqlAwsIamWorkloadIdentityTemplate, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	var templateArn *string
	if detail != nil {
		templateArn = detail.WorkloadIdentityTemplateArn
	}
	res, err := workloadIdentityTemplateByArn(a.MqlRuntime, templateArn)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.WorkloadIdentityTemplate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlAwsBedrockAgentCoreGateway) workloadIdentity() (*mqlAwsBedrockAgentCoreWorkloadIdentity, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.WorkloadIdentityDetails == nil || detail.WorkloadIdentityDetails.WorkloadIdentityArn == nil {
		a.WorkloadIdentity.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.bedrock.agentCore.workloadIdentity",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.WorkloadIdentityDetails.WorkloadIdentityArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsBedrockAgentCoreWorkloadIdentity), nil
}

func (a *mqlAwsBedrockAgentCoreGateway) targets() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(a.cacheRegion)
	ctx := context.Background()
	gatewayId := a.cacheGatewayId
	region := a.Region.Data
	res := []any{}
	paginator := bedrockagentcorecontrol.NewListGatewayTargetsPaginator(svc, &bedrockagentcorecontrol.ListGatewayTargetsInput{
		GatewayIdentifier: &gatewayId,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if cerr := agentCoreListError(err, "bedrock-agentcore:ListGatewayTargets"); cerr != nil {
				return nil, cerr
			}
			return res, nil
		}
		for _, t := range page.Items {
			mqlTarget, err := CreateResource(a.MqlRuntime, "aws.bedrock.agentCore.gatewayTarget", map[string]*llx.RawData{
				"__id":        llx.StringData(region + "/" + gatewayId + "/target/" + convert.ToValue(t.TargetId)),
				"targetId":    llx.StringDataPtr(t.TargetId),
				"gatewayId":   llx.StringData(gatewayId),
				"name":        llx.StringDataPtr(t.Name),
				"region":      llx.StringData(region),
				"status":      llx.StringData(string(t.Status)),
				"description": llx.StringDataPtr(t.Description),
				"createdAt":   llx.TimeDataPtr(t.CreatedAt),
				"updatedAt":   llx.TimeDataPtr(t.UpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			mqlTargetRes := mqlTarget.(*mqlAwsBedrockAgentCoreGatewayTarget)
			mqlTargetRes.cacheRegion = region
			res = append(res, mqlTargetRes)
		}
	}
	return res, nil
}

// --- Gateway rate limits ---

// rateConfigsToDicts renders a rate-limit rule's rate configs as a list of
// {rate, period} maps. An absent or empty list means that dimension of traffic
// is uncapped, which is preserved as an empty list rather than a null.
func rateConfigsToDicts(configs []bacctypes.RateConfig) []any {
	res := make([]any, 0, len(configs))
	for _, c := range configs {
		res = append(res, map[string]any{
			"rate":   convert.ToValue(c.Rate),
			"period": string(c.Period),
		})
	}
	return res
}

func (a *mqlAwsBedrockAgentCoreGateway) rateLimits() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(a.cacheRegion)
	ctx := context.Background()
	gatewayId := a.cacheGatewayId
	region := a.Region.Data
	res := []any{}
	paginator := bedrockagentcorecontrol.NewListGatewayRateLimitsPaginator(svc, &bedrockagentcorecontrol.ListGatewayRateLimitsInput{
		GatewayIdentifier: &gatewayId,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if cerr := agentCoreListError(err, "bedrock-agentcore:ListGatewayRateLimits"); cerr != nil {
				return nil, cerr
			}
			return res, nil
		}
		for _, rl := range page.RateLimits {
			dimensionKeys := make([]any, 0, len(rl.DimensionKeys))
			for _, k := range rl.DimensionKeys {
				dimensionKeys = append(dimensionKeys, k)
			}

			entries := make([]any, 0, len(rl.Entries))
			for _, e := range rl.Entries {
				entries = append(entries, map[string]any{
					"dimensions":  convert.MapToInterfaceMap(e.Dimensions),
					"requests":    rateConfigsToDicts(e.Requests),
					"tokens":      rateConfigsToDicts(e.Tokens),
					"connections": rateConfigsToDicts(e.Connections),
				})
			}

			rateLimitId := convert.ToValue(rl.RateLimitId)
			mqlRl, err := CreateResource(a.MqlRuntime, ResourceAwsBedrockAgentCoreGatewayRateLimit, map[string]*llx.RawData{
				"__id":          llx.StringData(region + "/" + gatewayId + "/rateLimit/" + rateLimitId),
				"id":            llx.StringData(rateLimitId),
				"gatewayId":     llx.StringData(gatewayId),
				"region":        llx.StringData(region),
				"status":        llx.StringData(string(rl.Status)),
				"description":   llx.StringDataPtr(rl.Description),
				"dimensionKeys": llx.ArrayData(dimensionKeys, types.String),
				"entries":       llx.ArrayData(entries, types.Dict),
				"createdAt":     llx.TimeDataPtr(rl.CreatedAt),
				"updatedAt":     llx.TimeDataPtr(rl.UpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlRl)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrockAgentCoreGatewayRateLimit) id() (string, error) {
	return a.Region.Data + "/" + a.GatewayId.Data + "/rateLimit/" + a.Id.Data, nil
}

// --- Capacity providers ---

func (a *mqlAwsBedrockAgentCore) capacityProviders() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return a.collectJobs(a.agentCoreRegionTasks(conn, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.BedrockAgentCoreControl(region)
		res := []any{}
		paginator := bedrockagentcorecontrol.NewListCapacityProvidersPaginator(svc, &bedrockagentcorecontrol.ListCapacityProvidersInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, cp := range page.CapacityProviders {
				mqlCp, err := CreateResource(a.MqlRuntime, ResourceAwsBedrockAgentCoreCapacityProvider, map[string]*llx.RawData{
					"__id":      llx.StringDataPtr(cp.CapacityProviderArn),
					"id":        llx.StringDataPtr(cp.CapacityProviderId),
					"arn":       llx.StringDataPtr(cp.CapacityProviderArn),
					"name":      llx.StringDataPtr(cp.Name),
					"region":    llx.StringData(region),
					"status":    llx.StringData(string(cp.Status)),
					"updatedAt": llx.TimeDataPtr(cp.LastUpdatedAt),
				})
				if err != nil {
					return nil, err
				}
				mqlCpRes := mqlCp.(*mqlAwsBedrockAgentCoreCapacityProvider)
				mqlCpRes.cacheRegion = region
				res = append(res, mqlCpRes)
			}
		}
		return res, nil
	}))
}

type mqlAwsBedrockAgentCoreCapacityProviderInternal struct {
	lazyTags
	cacheRegion string
	fetchLock   sync.Mutex
	fetched     atomic.Bool
	detail      *bedrockagentcorecontrol.GetCapacityProviderOutput
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) fetchDetail() (*bedrockagentcorecontrol.GetCapacityProviderOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	if a.Id.Error != nil {
		return nil, a.Id.Error
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(a.cacheRegion)
	capacityProviderId := a.Id.Data
	detail, err := svc.GetCapacityProvider(context.Background(), &bedrockagentcorecontrol.GetCapacityProviderInput{
		CapacityProviderId: &capacityProviderId,
	})
	if err != nil {
		return nil, err
	}
	a.detail = detail
	a.fetched.Store(true)
	return a.detail, nil
}

// ec2Config unwraps the compute-configuration union. EC2 is the only compute
// type this SDK version models; anything else yields a nil config and leaves
// the EC2-derived fields at their zero values.
func (a *mqlAwsBedrockAgentCoreCapacityProvider) ec2Config() (*bacctypes.Ec2Configuration, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return nil, nil
	}
	cfg, ok := detail.ComputeConfiguration.(*bacctypes.ComputeConfigurationMemberEc2Configuration)
	if !ok {
		return nil, nil
	}
	return &cfg.Value, nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) statusCode() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return string(detail.StatusCode), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) statusReason() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return convert.ToValue(detail.StatusReason), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) description() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return convert.ToValue(detail.Description), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) createdAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return nil, nil
	}
	return detail.CreatedAt, nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) operatorRole() (*mqlAwsIamRole, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.PermissionsConfiguration == nil ||
		convert.ToValue(detail.PermissionsConfiguration.CapacityProviderOperatorRoleArn) == "" {
		a.OperatorRole.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.iam.role",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.PermissionsConfiguration.CapacityProviderOperatorRoleArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsIamRole), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) subnets() ([]any, error) {
	cfg, err := a.ec2Config()
	if err != nil {
		return nil, err
	}
	res := []any{}
	if cfg == nil || cfg.VpcConfiguration == nil {
		return res, nil
	}
	for _, subnetId := range cfg.VpcConfiguration.Subnets {
		mqlSubnet, err := NewResource(a.MqlRuntime, "aws.vpc.subnet", map[string]*llx.RawData{
			"id":     llx.StringData(subnetId),
			"region": llx.StringData(a.Region.Data),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlSubnet)
	}
	return res, nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) securityGroups() ([]any, error) {
	cfg, err := a.ec2Config()
	if err != nil {
		return nil, err
	}
	res := []any{}
	if cfg == nil || cfg.VpcConfiguration == nil {
		return res, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	region := a.Region.Data
	for _, sgId := range cfg.VpcConfiguration.SecurityGroups {
		mqlSg, err := NewResource(a.MqlRuntime, "aws.ec2.securitygroup", map[string]*llx.RawData{
			"arn": llx.StringData(fmt.Sprintf(securityGroupArnPattern, region, conn.AccountId(), sgId)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlSg)
	}
	return res, nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) idleInstanceTimeout() (int64, error) {
	cfg, err := a.ec2Config()
	if err != nil {
		return 0, err
	}
	if cfg == nil || cfg.LifecycleConfiguration == nil {
		return 0, nil
	}
	return int64(convert.ToValue(cfg.LifecycleConfiguration.IdleInstanceTimeout)), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) maxInstanceLifetime() (int64, error) {
	cfg, err := a.ec2Config()
	if err != nil {
		return 0, err
	}
	if cfg == nil || cfg.LifecycleConfiguration == nil {
		return 0, nil
	}
	return int64(convert.ToValue(cfg.LifecycleConfiguration.MaxLifetime)), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) rootVolume() (*bacctypes.RootVolumeConfiguration, error) {
	cfg, err := a.ec2Config()
	if err != nil {
		return nil, err
	}
	if cfg == nil {
		return nil, nil
	}
	return cfg.RootVolume, nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) rootVolumeEncrypted() (bool, error) {
	rv, err := a.rootVolume()
	if err != nil || rv == nil {
		return false, err
	}
	return convert.ToValue(rv.Encrypted), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) rootVolumeFreeSpaceGiB() (int64, error) {
	rv, err := a.rootVolume()
	if err != nil || rv == nil {
		return 0, err
	}
	return int64(convert.ToValue(rv.FreeSpaceGiB)), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) rootVolumeIops() (int64, error) {
	rv, err := a.rootVolume()
	if err != nil || rv == nil {
		return 0, err
	}
	return int64(convert.ToValue(rv.Iops)), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) rootVolumeThroughput() (int64, error) {
	rv, err := a.rootVolume()
	if err != nil || rv == nil {
		return 0, err
	}
	return int64(convert.ToValue(rv.Throughput)), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) rootVolumeType() (string, error) {
	rv, err := a.rootVolume()
	if err != nil || rv == nil {
		return "", err
	}
	return string(rv.VolumeType), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) rootVolumeKmsKey() (*mqlAwsKmsKey, error) {
	rv, err := a.rootVolume()
	if err != nil {
		return nil, err
	}
	if rv == nil || convert.ToValue(rv.KmsKeyId) == "" {
		a.RootVolumeKmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.kms.key", map[string]*llx.RawData{
		"arn":    llx.StringDataPtr(rv.KmsKeyId),
		"region": llx.StringData(a.Region.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) volumes() ([]any, error) {
	cfg, err := a.ec2Config()
	if err != nil {
		return nil, err
	}
	res := []any{}
	if cfg == nil {
		return res, nil
	}
	region := a.Region.Data
	for _, v := range cfg.Volumes {
		ebs, ok := v.(*bacctypes.VolumeConfigurationMemberEbsConfiguration)
		if !ok {
			// A volume type this SDK version does not model yet.
			continue
		}
		name := convert.ToValue(ebs.Value.Name)
		mqlVol, err := CreateResource(a.MqlRuntime, ResourceAwsBedrockAgentCoreCapacityProviderVolume, map[string]*llx.RawData{
			"__id":       llx.StringData(a.Arn.Data + "/volume/" + name),
			"name":       llx.StringData(name),
			"sizeGiB":    llx.IntData(int64(convert.ToValue(ebs.Value.SizeGiB))),
			"encrypted":  llx.BoolDataPtr(ebs.Value.Encrypted),
			"iops":       llx.IntData(int64(convert.ToValue(ebs.Value.Iops))),
			"throughput": llx.IntData(int64(convert.ToValue(ebs.Value.Throughput))),
			"volumeType": llx.StringData(string(ebs.Value.VolumeType)),
		})
		if err != nil {
			return nil, err
		}
		mqlVolRes := mqlVol.(*mqlAwsBedrockAgentCoreCapacityProviderVolume)
		mqlVolRes.cacheRegion = region
		mqlVolRes.cacheKmsKeyId = convert.ToValue(ebs.Value.KmsKeyId)
		mqlVolRes.cacheSnapshotId = convert.ToValue(ebs.Value.SnapshotId)
		res = append(res, mqlVolRes)
	}
	return res, nil
}

// capacityProviderIdFromArn pulls the capacity provider id out of an ARN of the
// form arn:aws:bedrock-agentcore:<region>:<account>:capacity-provider/<id>.
func capacityProviderIdFromArn(capacityProviderArn string) (string, error) {
	_, after, ok := strings.CutLast(capacityProviderArn, "/")
	if !ok || after == "" {
		return "", fmt.Errorf("cannot derive capacity provider id from arn %q", capacityProviderArn)
	}
	return after, nil
}

// initAwsBedrockAgentCoreCapacityProvider resolves a capacity provider from its
// ARN. It builds and returns the resource rather than only filling in args, so
// the region needed for the later detail fetch travels with it.
func initAwsBedrockAgentCoreCapacityProvider(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch aws bedrock agentcore capacity provider")
	}
	arnVal := args["arn"].Value.(string)

	region, err := GetRegionFromArn(arnVal)
	if err != nil {
		return nil, nil, err
	}
	capacityProviderId, err := capacityProviderIdFromArn(arnVal)
	if err != nil {
		return nil, nil, err
	}

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(region)
	detail, err := svc.GetCapacityProvider(context.Background(), &bedrockagentcorecontrol.GetCapacityProviderInput{
		CapacityProviderId: &capacityProviderId,
	})
	if err != nil {
		return nil, nil, err
	}

	resource, err := CreateResource(runtime, ResourceAwsBedrockAgentCoreCapacityProvider, map[string]*llx.RawData{
		"__id":      llx.StringDataPtr(detail.CapacityProviderArn),
		"id":        llx.StringDataPtr(detail.CapacityProviderId),
		"arn":       llx.StringDataPtr(detail.CapacityProviderArn),
		"name":      llx.StringDataPtr(detail.Name),
		"region":    llx.StringData(region),
		"status":    llx.StringData(string(detail.Status)),
		"updatedAt": llx.TimeDataPtr(detail.LastUpdatedAt),
	})
	if err != nil {
		return nil, nil, err
	}

	mqlCp := resource.(*mqlAwsBedrockAgentCoreCapacityProvider)
	mqlCp.cacheRegion = region
	mqlCp.detail = detail
	mqlCp.fetched.Store(true)
	return nil, mqlCp, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) capacityProvider() (*mqlAwsBedrockAgentCoreCapacityProvider, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.CapacityProviderConfiguration == nil ||
		convert.ToValue(detail.CapacityProviderConfiguration.CapacityProviderArn) == "" {
		a.CapacityProvider.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.bedrock.agentCore.capacityProvider",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.CapacityProviderConfiguration.CapacityProviderArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsBedrockAgentCoreCapacityProvider), nil
}

type mqlAwsBedrockAgentCoreCapacityProviderVolumeInternal struct {
	cacheRegion     string
	cacheKmsKeyId   string
	cacheSnapshotId string
}

func (a *mqlAwsBedrockAgentCoreCapacityProviderVolume) kmsKey() (*mqlAwsKmsKey, error) {
	if a.cacheKmsKeyId == "" {
		a.KmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.kms.key", map[string]*llx.RawData{
		"arn":    llx.StringData(a.cacheKmsKeyId),
		"region": llx.StringData(a.cacheRegion),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsBedrockAgentCoreCapacityProviderVolume) snapshot() (*mqlAwsEc2Snapshot, error) {
	if a.cacheSnapshotId == "" {
		a.Snapshot.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.ec2.snapshot", map[string]*llx.RawData{
		"id":     llx.StringData(a.cacheSnapshotId),
		"region": llx.StringData(a.cacheRegion),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsEc2Snapshot), nil
}

// --- Gateway targets ---

type mqlAwsBedrockAgentCoreGatewayTargetInternal struct {
	cacheRegion string
	fetchLock   sync.Mutex
	fetched     bool
	detail      *bedrockagentcorecontrol.GetGatewayTargetOutput
}

func (a *mqlAwsBedrockAgentCoreGatewayTarget) id() (string, error) {
	return a.Region.Data + "/" + a.GatewayId.Data + "/target/" + a.TargetId.Data, nil
}

func (a *mqlAwsBedrockAgentCoreGatewayTarget) fetchDetail() (*bedrockagentcorecontrol.GetGatewayTargetOutput, error) {
	if a.fetched {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(a.cacheRegion)
	ctx := context.Background()
	gatewayId := a.GatewayId.Data
	targetId := a.TargetId.Data
	detail, err := svc.GetGatewayTarget(ctx, &bedrockagentcorecontrol.GetGatewayTargetInput{
		GatewayIdentifier: &gatewayId,
		TargetId:          &targetId,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("bedrock-agentcore:GetGatewayTarget"))
		}
		return nil, err
	}
	a.detail = detail
	a.fetched = true
	return a.detail, nil
}

func (a *mqlAwsBedrockAgentCoreGatewayTarget) targetConfiguration() (any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return nil, nil
	}
	return convert.JsonToDict(detail.TargetConfiguration)
}

func (a *mqlAwsBedrockAgentCoreGatewayTarget) credentialProviderConfigurations() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return nil, nil
	}
	return convert.JsonToDictSlice(detail.CredentialProviderConfigurations)
}

// --- Agent runtimes ---

func (a *mqlAwsBedrockAgentCore) runtimes() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return a.collectJobs(a.agentCoreRegionTasks(conn, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.BedrockAgentCoreControl(region)
		res := []any{}
		paginator := bedrockagentcorecontrol.NewListAgentRuntimesPaginator(svc, &bedrockagentcorecontrol.ListAgentRuntimesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, rt := range page.AgentRuntimes {
				mqlRt, err := CreateResource(a.MqlRuntime, "aws.bedrock.agentCore.runtime", map[string]*llx.RawData{
					"__id":        llx.StringDataPtr(rt.AgentRuntimeArn),
					"id":          llx.StringDataPtr(rt.AgentRuntimeId),
					"arn":         llx.StringDataPtr(rt.AgentRuntimeArn),
					"name":        llx.StringDataPtr(rt.AgentRuntimeName),
					"region":      llx.StringData(region),
					"version":     llx.StringDataPtr(rt.AgentRuntimeVersion),
					"status":      llx.StringData(string(rt.Status)),
					"description": llx.StringDataPtr(rt.Description),
					"updatedAt":   llx.TimeDataPtr(rt.LastUpdatedAt),
				})
				if err != nil {
					return nil, err
				}
				mqlRtRes := mqlRt.(*mqlAwsBedrockAgentCoreRuntime)
				mqlRtRes.cacheRegion = region
				res = append(res, mqlRtRes)
			}
		}
		return filterByTags(ctx, conn.Filters.General, res, func(item any) (map[string]any, error) {
			return item.(*mqlAwsBedrockAgentCoreRuntime).tags()
		}), nil
	}))
}

// initAwsBedrockAgentCoreRuntime resolves a single agent runtime from its ARN,
// which is how a discovered aws-bedrock-agentcore-runtime asset is scanned. It
// reads the runtime with one GetAgentRuntime call and keeps that response as
// the runtime's detail, so the fields it backs need no second call.
func initAwsBedrockAgentCoreRuntime(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	if len(args) == 0 {
		if assetArn := getAssetIdentifier(runtime, connection.PlatformBedrockAgentcoreRuntime); assetArn != "" {
			args["arn"] = llx.StringData(assetArn)
		}
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to fetch aws.bedrock.agentCore.runtime")
	}
	arnVal, ok := args["arn"].Value.(string)
	if !ok {
		return nil, nil, errors.New("wrong type for 'arn' in aws.bedrock.agentCore.runtime initialization, it must be a string")
	}
	region, runtimeId, err := regionAndIdFromArn(arnVal, "bedrock-agentcore", "runtime")
	if err != nil {
		return nil, nil, err
	}

	// Checked before the API call: discovery and earlier references have
	// usually built the resource already, and NewResource would discard this one
	// in favour of it.
	if cached := cachedByArn(runtime, ResourceAwsBedrockAgentCoreRuntime, arnVal); cached != nil {
		return args, cached, nil
	}

	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(region)
	detail, err := svc.GetAgentRuntime(context.Background(), &bedrockagentcorecontrol.GetAgentRuntimeInput{AgentRuntimeId: &runtimeId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, nil, llx.Forbidden(err, llx.WithPermissions("bedrock-agentcore:GetAgentRuntime"))
		}
		return nil, nil, err
	}

	resource, err := CreateResource(runtime, ResourceAwsBedrockAgentCoreRuntime, map[string]*llx.RawData{
		"__id":        llx.StringDataPtr(detail.AgentRuntimeArn),
		"id":          llx.StringDataPtr(detail.AgentRuntimeId),
		"arn":         llx.StringDataPtr(detail.AgentRuntimeArn),
		"name":        llx.StringDataPtr(detail.AgentRuntimeName),
		"region":      llx.StringData(region),
		"version":     llx.StringDataPtr(detail.AgentRuntimeVersion),
		"status":      llx.StringData(string(detail.Status)),
		"description": llx.StringDataPtr(detail.Description),
		"updatedAt":   llx.TimeDataPtr(detail.LastUpdatedAt),
	})
	if err != nil {
		return nil, nil, err
	}

	mqlRt := resource.(*mqlAwsBedrockAgentCoreRuntime)
	// CreateResource hands back the cached runtime when a list already built
	// it; keep whatever detail that one fetched.
	mqlRt.fetchLock.Lock()
	defer mqlRt.fetchLock.Unlock()
	if !mqlRt.fetched {
		mqlRt.cacheRegion = region
		mqlRt.detail = detail
		mqlRt.fetched = true
	}
	return nil, mqlRt, nil
}

type mqlAwsBedrockAgentCoreRuntimeInternal struct {
	lazyTags
	agentCorePolicyCache
	cacheRegion string
	fetchLock   sync.Mutex
	fetched     bool
	detail      *bedrockagentcorecontrol.GetAgentRuntimeOutput
}

func (a *mqlAwsBedrockAgentCoreRuntime) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) fetchDetail() (*bedrockagentcorecontrol.GetAgentRuntimeOutput, error) {
	if a.fetched {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(a.cacheRegion)
	ctx := context.Background()
	runtimeId := a.Id.Data
	detail, err := svc.GetAgentRuntime(ctx, &bedrockagentcorecontrol.GetAgentRuntimeInput{AgentRuntimeId: &runtimeId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("bedrock-agentcore:GetAgentRuntime"))
		}
		return nil, err
	}
	a.detail = detail
	a.fetched = true
	return a.detail, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) roleArn() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil {
		return "", nil
	}
	return convert.ToValue(detail.RoleArn), nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) iamRole() (*mqlAwsIamRole, error) {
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

func (a *mqlAwsBedrockAgentCoreRuntime) networkMode() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.NetworkConfiguration == nil {
		return "", nil
	}
	return string(detail.NetworkConfiguration.NetworkMode), nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) authorizerType() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	authorizer := agentRuntimeAuthorizerType(detail)
	if authorizer == "" {
		a.AuthorizerType.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return authorizer, nil
}

// agentRuntimeAuthorizerType names the inbound authorizer of a runtime.
// AuthorizerConfiguration is a union whose only member is a custom JWT
// authorizer, and a runtime without one authorizes callers with IAM SigV4. It
// is empty when the runtime was not read or uses an authorizer this version
// does not know.
func agentRuntimeAuthorizerType(detail *bedrockagentcorecontrol.GetAgentRuntimeOutput) string {
	if detail == nil {
		return ""
	}
	switch detail.AuthorizerConfiguration.(type) {
	case nil:
		return "AWS_IAM"
	case *bacctypes.AuthorizerConfigurationMemberCustomJWTAuthorizer:
		return "CUSTOM_JWT"
	default:
		return ""
	}
}

func (a *mqlAwsBedrockAgentCoreRuntime) platformVersion() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	v := agentRuntimePlatformVersion(detail)
	if v == nil {
		a.PlatformVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *v, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) cpuArchitectures() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return agentRuntimeCpuArchitectures(detail), nil
}

// agentRuntimeCpuArchitectures lists the CPU architectures GetAgentRuntime
// reports, empty when the response or its CPU configurations are absent.
func agentRuntimeCpuArchitectures(detail *bedrockagentcorecontrol.GetAgentRuntimeOutput) []any {
	res := []any{}
	if detail == nil {
		return res
	}
	for _, c := range detail.CpuConfigurations {
		if c.Architecture != "" {
			res = append(res, string(c.Architecture))
		}
	}
	return res
}

// agentRuntimePlatformVersion returns the runtime platform version reported by
// GetAgentRuntime, or nil when the response or the value is absent.
func agentRuntimePlatformVersion(detail *bedrockagentcorecontrol.GetAgentRuntimeOutput) *string {
	if detail == nil || detail.PlatformVersion == nil || *detail.PlatformVersion == "" {
		return nil
	}
	return detail.PlatformVersion
}

func (a *mqlAwsBedrockAgentCoreRuntime) environmentVariables() (map[string]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return nil, nil
	}
	return convert.MapToInterfaceMap(detail.EnvironmentVariables), nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) endpoints() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(a.cacheRegion)
	ctx := context.Background()
	runtimeId := a.Id.Data
	region := a.Region.Data
	res := []any{}
	paginator := bedrockagentcorecontrol.NewListAgentRuntimeEndpointsPaginator(svc, &bedrockagentcorecontrol.ListAgentRuntimeEndpointsInput{
		AgentRuntimeId: &runtimeId,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if cerr := agentCoreListError(err, "bedrock-agentcore:ListAgentRuntimeEndpoints"); cerr != nil {
				return nil, cerr
			}
			return res, nil
		}
		for _, ep := range page.RuntimeEndpoints {
			mqlEp, err := CreateResource(a.MqlRuntime, "aws.bedrock.agentCore.runtimeEndpoint", map[string]*llx.RawData{
				"__id":            llx.StringDataPtr(ep.AgentRuntimeEndpointArn),
				"id":              llx.StringDataPtr(ep.Id),
				"arn":             llx.StringDataPtr(ep.AgentRuntimeEndpointArn),
				"agentRuntimeArn": llx.StringDataPtr(ep.AgentRuntimeArn),
				"name":            llx.StringDataPtr(ep.Name),
				"region":          llx.StringData(region),
				"status":          llx.StringData(string(ep.Status)),
				"description":     llx.StringDataPtr(ep.Description),
				"liveVersion":     llx.StringDataPtr(ep.LiveVersion),
				"targetVersion":   llx.StringDataPtr(ep.TargetVersion),
				"createdAt":       llx.TimeDataPtr(ep.CreatedAt),
				"updatedAt":       llx.TimeDataPtr(ep.LastUpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			mqlEp.(*mqlAwsBedrockAgentCoreRuntimeEndpoint).parent = a
			res = append(res, mqlEp)
		}
	}
	return res, nil
}

func (a *mqlAwsBedrockAgentCoreRuntimeEndpoint) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsBedrockAgentCoreRuntimeEndpoint) agentRuntime() (*mqlAwsBedrockAgentCoreRuntime, error) {
	if a.parent == nil {
		a.AgentRuntime.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return a.parent, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) environmentVariableNames() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return []any{}, nil
	}
	return agentRuntimeEnvironmentVariableNames(detail.EnvironmentVariables), nil
}

// agentRuntimeEnvironmentVariableNames returns the sorted variable names and
// drops the values, which may hold plaintext secrets.
func agentRuntimeEnvironmentVariableNames(env map[string]string) []any {
	names := make([]string, 0, len(env))
	for k := range env {
		names = append(names, k)
	}
	sort.Strings(names)
	res := make([]any, len(names))
	for i, n := range names {
		res[i] = n
	}
	return res
}

func (a *mqlAwsBedrockAgentCoreRuntime) createdAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.CreatedAt == nil {
		a.CreatedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return detail.CreatedAt, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) failureReason() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.FailureReason == nil || *detail.FailureReason == "" {
		a.FailureReason.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *detail.FailureReason, nil
}

// agentRuntimePortRange is one entry of a runtime's allowed ports. A single
// port is reported as a range whose bounds are equal.
type agentRuntimePortRange struct {
	from int64
	to   int64
}

// agentRuntimeAllowedPortRanges flattens the port / port-range union into
// inclusive ranges. Ranges missing a bound and union members this SDK version
// does not model are skipped.
func agentRuntimeAllowedPortRanges(ports []bacctypes.AllowedPort) []agentRuntimePortRange {
	res := []agentRuntimePortRange{}
	for _, p := range ports {
		switch v := p.(type) {
		case *bacctypes.AllowedPortMemberPort:
			res = append(res, agentRuntimePortRange{from: int64(v.Value), to: int64(v.Value)})
		case *bacctypes.AllowedPortMemberPortRange:
			if v.Value.From == nil || v.Value.To == nil {
				continue
			}
			res = append(res, agentRuntimePortRange{from: int64(*v.Value.From), to: int64(*v.Value.To)})
		}
	}
	return res
}

func (a *mqlAwsBedrockAgentCoreRuntime) allowedPorts() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return []any{}, nil
	}
	res := []any{}
	for _, pr := range agentRuntimeAllowedPortRanges(detail.AllowedPorts) {
		mqlPort, err := CreateResource(a.MqlRuntime, ResourceAwsBedrockAgentCoreRuntimeAllowedPort, map[string]*llx.RawData{
			"__id":     llx.StringData(fmt.Sprintf("%s/allowedPorts/%d-%d", a.Arn.Data, pr.from, pr.to)),
			"fromPort": llx.IntData(pr.from),
			"toPort":   llx.IntData(pr.to),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlPort)
	}
	return res, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) protocolConfig() (*bacctypes.ProtocolConfiguration, error) {
	detail, err := a.fetchDetail()
	if err != nil || detail == nil {
		return nil, err
	}
	return detail.ProtocolConfiguration, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) serverProtocol() (string, error) {
	pc, err := a.protocolConfig()
	if err != nil {
		return "", err
	}
	if pc == nil || pc.ServerProtocol == "" {
		a.ServerProtocol.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(pc.ServerProtocol), nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) protocolPort() (int64, error) {
	pc, err := a.protocolConfig()
	if err != nil {
		return 0, err
	}
	if pc == nil || pc.Port == nil {
		a.ProtocolPort.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*pc.Port), nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) protocolPath() (string, error) {
	pc, err := a.protocolConfig()
	if err != nil {
		return "", err
	}
	if pc == nil || pc.Path == nil || *pc.Path == "" {
		a.ProtocolPath.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *pc.Path, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) idleSessionTimeout() (int64, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if detail == nil || detail.LifecycleConfiguration == nil || detail.LifecycleConfiguration.IdleRuntimeSessionTimeout == nil {
		a.IdleSessionTimeout.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*detail.LifecycleConfiguration.IdleRuntimeSessionTimeout), nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) maxLifetime() (int64, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if detail == nil || detail.LifecycleConfiguration == nil || detail.LifecycleConfiguration.MaxLifetime == nil {
		a.MaxLifetime.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*detail.LifecycleConfiguration.MaxLifetime), nil
}

// agentRuntimeArtifactInfo is the container-or-code-package union of a
// runtime's artifact. Members that do not apply stay nil.
type agentRuntimeArtifactInfo struct {
	containerUri   *string
	codeRuntime    *string
	codeEntryPoint []string
	codeBucket     *string
	codeS3Prefix   *string
}

func agentRuntimeArtifactOf(artifact bacctypes.AgentRuntimeArtifact) agentRuntimeArtifactInfo {
	info := agentRuntimeArtifactInfo{}
	switch v := artifact.(type) {
	case *bacctypes.AgentRuntimeArtifactMemberContainerConfiguration:
		if v.Value.ContainerUri != nil && *v.Value.ContainerUri != "" {
			info.containerUri = v.Value.ContainerUri
		}
	case *bacctypes.AgentRuntimeArtifactMemberCodeConfiguration:
		if v.Value.Runtime != "" {
			rt := string(v.Value.Runtime)
			info.codeRuntime = &rt
		}
		info.codeEntryPoint = v.Value.EntryPoint
		if s3, ok := v.Value.Code.(*bacctypes.CodeMemberS3); ok {
			if s3.Value.Bucket != nil && *s3.Value.Bucket != "" {
				info.codeBucket = s3.Value.Bucket
			}
			if s3.Value.Prefix != nil && *s3.Value.Prefix != "" {
				info.codeS3Prefix = s3.Value.Prefix
			}
		}
	}
	return info
}

func (a *mqlAwsBedrockAgentCoreRuntime) artifact() (agentRuntimeArtifactInfo, error) {
	detail, err := a.fetchDetail()
	if err != nil || detail == nil {
		return agentRuntimeArtifactInfo{}, err
	}
	return agentRuntimeArtifactOf(detail.AgentRuntimeArtifact), nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) containerUri() (string, error) {
	info, err := a.artifact()
	if err != nil {
		return "", err
	}
	if info.containerUri == nil {
		a.ContainerUri.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *info.containerUri, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) codeRuntime() (string, error) {
	info, err := a.artifact()
	if err != nil {
		return "", err
	}
	if info.codeRuntime == nil {
		a.CodeRuntime.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *info.codeRuntime, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) codeEntryPoint() ([]any, error) {
	info, err := a.artifact()
	if err != nil {
		return nil, err
	}
	return convert.SliceAnyToInterface(info.codeEntryPoint), nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) codeBucket() (*mqlAwsS3Bucket, error) {
	info, err := a.artifact()
	if err != nil {
		return nil, err
	}
	if info.codeBucket == nil {
		a.CodeBucket.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsS3Bucket, map[string]*llx.RawData{
		"name": llx.StringDataPtr(info.codeBucket),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsS3Bucket), nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) codeS3Prefix() (string, error) {
	info, err := a.artifact()
	if err != nil {
		return "", err
	}
	if info.codeS3Prefix == nil {
		a.CodeS3Prefix.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *info.codeS3Prefix, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) requiresMmdsV2() (bool, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return false, err
	}
	if detail == nil || detail.MetadataConfiguration == nil || detail.MetadataConfiguration.RequireMMDSV2 == nil {
		a.RequiresMmdsV2.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *detail.MetadataConfiguration.RequireMMDSV2, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) workloadIdentity() (*mqlAwsBedrockAgentCoreWorkloadIdentity, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.WorkloadIdentityDetails == nil || detail.WorkloadIdentityDetails.WorkloadIdentityArn == nil || *detail.WorkloadIdentityDetails.WorkloadIdentityArn == "" {
		a.WorkloadIdentity.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.bedrock.agentCore.workloadIdentity",
		map[string]*llx.RawData{"arn": llx.StringDataPtr(detail.WorkloadIdentityDetails.WorkloadIdentityArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsBedrockAgentCoreWorkloadIdentity), nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) workloadIdentityTemplate() (*mqlAwsIamWorkloadIdentityTemplate, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	var templateArn *string
	if detail != nil {
		templateArn = detail.WorkloadIdentityTemplateArn
	}
	res, err := workloadIdentityTemplateByArn(a.MqlRuntime, templateArn)
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.WorkloadIdentityTemplate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) quarantineStatus() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if detail == nil || detail.QuarantineStatus == "" {
		a.QuarantineStatus.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(detail.QuarantineStatus), nil
}

func (a *mqlAwsBedrockAgentCoreRuntime) versions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(a.cacheRegion)
	ctx := context.Background()
	runtimeId := a.Id.Data
	res := []any{}
	paginator := bedrockagentcorecontrol.NewListAgentRuntimeVersionsPaginator(svc, &bedrockagentcorecontrol.ListAgentRuntimeVersionsInput{
		AgentRuntimeId: &runtimeId,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("bedrock-agentcore:ListAgentRuntimeVersions"))
			}
			return nil, err
		}
		for _, v := range page.AgentRuntimes {
			version := convert.ToValue(v.AgentRuntimeVersion)
			mqlV, err := CreateResource(a.MqlRuntime, ResourceAwsBedrockAgentCoreRuntimeVersion, map[string]*llx.RawData{
				"__id":        llx.StringData(a.Arn.Data + "/versions/" + version),
				"version":     llx.StringData(version),
				"status":      llx.StringData(string(v.Status)),
				"description": llx.StringDataPtr(v.Description),
				"updatedAt":   llx.TimeDataPtr(v.LastUpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlV)
		}
	}
	return res, nil
}

// --- Memory ---

func (a *mqlAwsBedrockAgentCore) memories() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return a.collectJobs(a.agentCoreRegionTasks(conn, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.BedrockAgentCoreControl(region)
		res := []any{}
		paginator := bedrockagentcorecontrol.NewListMemoriesPaginator(svc, &bedrockagentcorecontrol.ListMemoriesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, m := range page.Memories {
				mqlMem, err := CreateResource(a.MqlRuntime, "aws.bedrock.agentCore.memory", map[string]*llx.RawData{
					"__id":      llx.StringDataPtr(m.Arn),
					"id":        llx.StringDataPtr(m.Id),
					"arn":       llx.StringDataPtr(m.Arn),
					"region":    llx.StringData(region),
					"status":    llx.StringData(string(m.Status)),
					"createdAt": llx.TimeDataPtr(m.CreatedAt),
					"updatedAt": llx.TimeDataPtr(m.UpdatedAt),
				})
				if err != nil {
					return nil, err
				}
				mqlMem.(*mqlAwsBedrockAgentCoreMemory).cacheRegion = region
				res = append(res, mqlMem)
			}
		}
		return res, nil
	}))
}

type mqlAwsBedrockAgentCoreMemoryInternal struct {
	lazyTags
	cacheRegion string
	fetchLock   sync.Mutex
	fetched     atomic.Bool
	detail      *bedrockagentcorecontrol.GetMemoryOutput
}

func (a *mqlAwsBedrockAgentCoreMemory) id() (string, error) {
	return a.Arn.Data, nil
}

// fetchDetail reads the full memory store. ListMemories returns a summary that
// omits the namespace keys, so they need a per-store call.
func (a *mqlAwsBedrockAgentCoreMemory) fetchDetail() (*bedrockagentcorecontrol.GetMemoryOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	if a.Id.Error != nil {
		return nil, a.Id.Error
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(a.cacheRegion)
	memoryId := a.Id.Data
	detail, err := svc.GetMemory(context.Background(), &bedrockagentcorecontrol.GetMemoryInput{
		MemoryId: &memoryId,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("bedrock-agentcore:GetMemory"))
		}
		return nil, err
	}
	a.detail = detail
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsBedrockAgentCoreMemory) namespaceKeys() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.Memory == nil {
		return []any{}, nil
	}

	res := make([]any, 0, len(detail.Memory.NamespaceKeys))
	for _, entry := range detail.Memory.NamespaceKeys {
		if entry.Key == nil {
			continue
		}

		// A key with no validation accepts any value. Reporting an empty
		// allowed-value list and an empty pattern is the honest rendering of
		// that: neither constraint is in force.
		allowed := []any{}
		regexPattern := ""
		if entry.Validation != nil {
			for _, v := range entry.Validation.AllowedValues {
				allowed = append(allowed, v)
			}
			if entry.Validation.RegexPattern != nil {
				regexPattern = *entry.Validation.RegexPattern
			}
		}

		mqlKey, err := CreateResource(a.MqlRuntime, "aws.bedrock.agentCore.memory.namespaceKey",
			map[string]*llx.RawData{
				"__id":          llx.StringData(a.Arn.Data + "/namespaceKey/" + *entry.Key),
				"key":           llx.StringDataPtr(entry.Key),
				"allowedValues": llx.ArrayData(allowed, types.String),
				"regexPattern":  llx.StringData(regexPattern),
			})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlKey)
	}
	return res, nil
}

func (a *mqlAwsBedrockAgentCoreMemory) kmsKey() (*mqlAwsKmsKey, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.Memory == nil || convert.ToValue(detail.Memory.EncryptionKeyArn) == "" {
		a.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.kms.key", map[string]*llx.RawData{
		"arn": llx.StringDataPtr(detail.Memory.EncryptionKeyArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsBedrockAgentCoreMemory) iamRole() (*mqlAwsIamRole, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	var roleArn *string
	if detail != nil && detail.Memory != nil {
		roleArn = detail.Memory.MemoryExecutionRoleArn
	}
	return agentCoreRole(a.MqlRuntime, roleArn, &a.IamRole)
}

func (a *mqlAwsBedrockAgentCoreMemory) eventExpiryDuration() (int64, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return 0, err
	}
	if detail == nil || detail.Memory == nil || detail.Memory.EventExpiryDuration == nil {
		a.EventExpiryDuration.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*detail.Memory.EventExpiryDuration), nil
}

func (a *mqlAwsBedrockAgentCoreMemory) deliveryStreams() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := []any{}
	if detail == nil || detail.Memory == nil {
		return res, nil
	}
	for _, streamArn := range memoryDeliveryStreamArns(detail.Memory.StreamDeliveryResources) {
		mqlStream, err := NewResource(a.MqlRuntime, "aws.kinesis.stream", map[string]*llx.RawData{
			"arn": llx.StringData(streamArn),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlStream)
	}
	return res, nil
}

// memoryDeliveryStreamArns returns the Kinesis data stream ARNs a memory store
// delivers its records to, skipping destination kinds other than Kinesis and
// entries without an ARN.
func memoryDeliveryStreamArns(resources *bacctypes.StreamDeliveryResources) []string {
	arns := []string{}
	if resources == nil {
		return arns
	}
	for _, r := range resources.Resources {
		kinesis, ok := r.(*bacctypes.StreamDeliveryResourceMemberKinesis)
		if !ok {
			continue
		}
		if streamArn := convert.ToValue(kinesis.Value.DataStreamArn); streamArn != "" {
			arns = append(arns, streamArn)
		}
	}
	return arns
}

// --- Browsers ---

func (a *mqlAwsBedrockAgentCore) browsers() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return a.collectJobs(a.agentCoreRegionTasks(conn, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.BedrockAgentCoreControl(region)
		res := []any{}
		paginator := bedrockagentcorecontrol.NewListBrowsersPaginator(svc, &bedrockagentcorecontrol.ListBrowsersInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, b := range page.BrowserSummaries {
				mqlBrowser, err := CreateResource(a.MqlRuntime, "aws.bedrock.agentCore.browser", map[string]*llx.RawData{
					"__id":        llx.StringDataPtr(b.BrowserArn),
					"id":          llx.StringDataPtr(b.BrowserId),
					"arn":         llx.StringDataPtr(b.BrowserArn),
					"name":        llx.StringDataPtr(b.Name),
					"region":      llx.StringData(region),
					"status":      llx.StringData(string(b.Status)),
					"description": llx.StringDataPtr(b.Description),
					"createdAt":   llx.TimeDataPtr(b.CreatedAt),
					"updatedAt":   llx.TimeDataPtr(b.LastUpdatedAt),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlBrowser)
			}
		}
		return res, nil
	}))
}

type mqlAwsBedrockAgentCoreBrowserInternal struct {
	lazyTags
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *bedrockagentcorecontrol.GetBrowserOutput
}

func (a *mqlAwsBedrockAgentCoreBrowser) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsBedrockAgentCoreBrowser) fetchDetail() (*bedrockagentcorecontrol.GetBrowserOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	if a.Id.Error != nil {
		return nil, a.Id.Error
	}
	if a.Region.Error != nil {
		return nil, a.Region.Error
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(a.Region.Data)
	browserId := a.Id.Data
	detail, err := svc.GetBrowser(context.Background(), &bedrockagentcorecontrol.GetBrowserInput{BrowserId: &browserId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("bedrock-agentcore:GetBrowser"))
		}
		return nil, err
	}
	a.detail = detail
	a.fetched.Store(true)
	return a.detail, nil
}

type mqlAwsBedrockAgentCoreFilesystemConfigurationInternal struct {
	cacheEfsFilesystemArn string
}

func (a *mqlAwsBedrockAgentCoreFilesystemConfiguration) fileSystem() (*mqlAwsEfsFilesystem, error) {
	if a.cacheEfsFilesystemArn == "" {
		a.FileSystem.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.efs.filesystem", map[string]*llx.RawData{
		"arn": llx.StringData(a.cacheEfsFilesystemArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsEfsFilesystem), nil
}

// newAgentCoreFilesystemConfigurations flattens the EFS / S3 Files union that
// AgentCore returns for a sandbox's mounts into one resource per mount.
func newAgentCoreFilesystemConfigurations(runtime *plugin.Runtime, parentArn string, configs []bacctypes.ToolsFileSystemConfiguration) ([]any, error) {
	res := []any{}
	for _, cfg := range configs {
		var kind, accessPointArn, fileSystemArn, mountPath string
		switch v := cfg.(type) {
		case *bacctypes.ToolsFileSystemConfigurationMemberEfsConfiguration:
			kind = "EFS"
			accessPointArn = convert.ToValue(v.Value.AccessPointArn)
			fileSystemArn = convert.ToValue(v.Value.FileSystemArn)
			mountPath = convert.ToValue(v.Value.MountPath)
		case *bacctypes.ToolsFileSystemConfigurationMemberS3FilesConfiguration:
			kind = "S3_FILES"
			accessPointArn = convert.ToValue(v.Value.AccessPointArn)
			fileSystemArn = convert.ToValue(v.Value.FileSystemArn)
			mountPath = convert.ToValue(v.Value.MountPath)
		default:
			// A mount type this SDK version does not model yet.
			continue
		}

		mqlCfg, err := CreateResource(runtime, "aws.bedrock.agentCore.filesystemConfiguration", map[string]*llx.RawData{
			"__id":           llx.StringData(parentArn + "/filesystemConfigurations/" + mountPath),
			"type":           llx.StringData(kind),
			"accessPointArn": llx.StringData(accessPointArn),
			"fileSystemArn":  llx.StringData(fileSystemArn),
			"mountPath":      llx.StringData(mountPath),
		})
		if err != nil {
			return nil, err
		}
		if kind == "EFS" {
			mqlCfg.(*mqlAwsBedrockAgentCoreFilesystemConfiguration).cacheEfsFilesystemArn = fileSystemArn
		}
		res = append(res, mqlCfg)
	}
	return res, nil
}

func (a *mqlAwsBedrockAgentCoreBrowser) filesystemConfigurations() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return []any{}, nil
	}
	return newAgentCoreFilesystemConfigurations(a.MqlRuntime, a.Arn.Data, detail.FilesystemConfigurations)
}

// --- Code interpreters ---

func (a *mqlAwsBedrockAgentCore) codeInterpreters() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return a.collectJobs(a.agentCoreRegionTasks(conn, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.BedrockAgentCoreControl(region)
		res := []any{}
		paginator := bedrockagentcorecontrol.NewListCodeInterpretersPaginator(svc, &bedrockagentcorecontrol.ListCodeInterpretersInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, ci := range page.CodeInterpreterSummaries {
				mqlCi, err := CreateResource(a.MqlRuntime, "aws.bedrock.agentCore.codeInterpreter", map[string]*llx.RawData{
					"__id":        llx.StringDataPtr(ci.CodeInterpreterArn),
					"id":          llx.StringDataPtr(ci.CodeInterpreterId),
					"arn":         llx.StringDataPtr(ci.CodeInterpreterArn),
					"name":        llx.StringDataPtr(ci.Name),
					"region":      llx.StringData(region),
					"status":      llx.StringData(string(ci.Status)),
					"description": llx.StringDataPtr(ci.Description),
					"createdAt":   llx.TimeDataPtr(ci.CreatedAt),
					"updatedAt":   llx.TimeDataPtr(ci.LastUpdatedAt),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlCi)
			}
		}
		return res, nil
	}))
}

type mqlAwsBedrockAgentCoreCodeInterpreterInternal struct {
	lazyTags
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *bedrockagentcorecontrol.GetCodeInterpreterOutput
}

func (a *mqlAwsBedrockAgentCoreCodeInterpreter) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsBedrockAgentCoreCodeInterpreter) fetchDetail() (*bedrockagentcorecontrol.GetCodeInterpreterOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	if a.Id.Error != nil {
		return nil, a.Id.Error
	}
	if a.Region.Error != nil {
		return nil, a.Region.Error
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(a.Region.Data)
	codeInterpreterId := a.Id.Data
	detail, err := svc.GetCodeInterpreter(context.Background(), &bedrockagentcorecontrol.GetCodeInterpreterInput{
		CodeInterpreterId: &codeInterpreterId,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("bedrock-agentcore:GetCodeInterpreter"))
		}
		return nil, err
	}
	a.detail = detail
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsBedrockAgentCoreCodeInterpreter) filesystemConfigurations() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil {
		return []any{}, nil
	}
	return newAgentCoreFilesystemConfigurations(a.MqlRuntime, a.Arn.Data, detail.FilesystemConfigurations)
}

// --- Identity: OAuth2 credential providers ---

func (a *mqlAwsBedrockAgentCore) oauth2CredentialProviders() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return a.collectJobs(a.agentCoreRegionTasks(conn, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.BedrockAgentCoreControl(region)
		res := []any{}
		var nextToken *string
		for {
			page, err := svc.ListOauth2CredentialProviders(ctx, &bedrockagentcorecontrol.ListOauth2CredentialProvidersInput{
				NextToken: nextToken,
			})
			if err != nil {
				return nil, err
			}
			for _, p := range page.CredentialProviders {
				mqlProvider, err := CreateResource(a.MqlRuntime, "aws.bedrock.agentCore.oauth2CredentialProvider", map[string]*llx.RawData{
					"__id":      llx.StringDataPtr(p.CredentialProviderArn),
					"arn":       llx.StringDataPtr(p.CredentialProviderArn),
					"name":      llx.StringDataPtr(p.Name),
					"region":    llx.StringData(region),
					"vendor":    llx.StringData(string(p.CredentialProviderVendor)),
					"createdAt": llx.TimeDataPtr(p.CreatedTime),
					"updatedAt": llx.TimeDataPtr(p.LastUpdatedTime),
				})
				if err != nil {
					return nil, err
				}
				mqlProvider.(*mqlAwsBedrockAgentCoreOauth2CredentialProvider).cacheRegion = region
				res = append(res, mqlProvider)
			}
			if page.NextToken == nil {
				break
			}
			nextToken = page.NextToken
		}
		return res, nil
	}))
}

func (a *mqlAwsBedrockAgentCoreOauth2CredentialProvider) id() (string, error) {
	return a.Arn.Data, nil
}

// fetchDetail reads the provider's OAuth2 configuration once. The client
// secret stays in its Secrets Manager secret and is never read.
func (a *mqlAwsBedrockAgentCoreOauth2CredentialProvider) fetchDetail() (*bedrockagentcorecontrol.GetOauth2CredentialProviderOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	region := a.cacheRegion
	if region == "" {
		region = a.Region.Data
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(region)
	name := a.Name.Data
	detail, err := svc.GetOauth2CredentialProvider(context.Background(), &bedrockagentcorecontrol.GetOauth2CredentialProviderInput{Name: &name})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("bedrock-agentcore:GetOauth2CredentialProvider"))
		}
		return nil, err
	}
	a.detail = detail
	a.fetched.Store(true)
	return a.detail, nil
}

// oauth2ProviderConfig is the part of an OAuth2 credential provider's
// configuration mql exposes. Pointers are nil when the vendor's configuration
// does not carry the value.
type oauth2ProviderConfig struct {
	clientId                   *string
	discoveryUrl               string
	clientAuthenticationMethod *string
	refreshBeforeExpirySeconds *int32
	privateEndpoint            gatewayTargetPrivateEndpoint
}

func oauth2ProviderConfigOf(out bacctypes.Oauth2ProviderConfigOutput) oauth2ProviderConfig {
	res := oauth2ProviderConfig{}
	var discovery bacctypes.Oauth2Discovery
	switch v := out.(type) {
	case *bacctypes.Oauth2ProviderConfigOutputMemberCustomOauth2ProviderConfig:
		res.clientId = v.Value.ClientId
		discovery = v.Value.OauthDiscovery
		if v.Value.ClientAuthenticationMethod != "" {
			m := string(v.Value.ClientAuthenticationMethod)
			res.clientAuthenticationMethod = &m
		}
		if v.Value.TokenRefreshConfig != nil {
			res.refreshBeforeExpirySeconds = v.Value.TokenRefreshConfig.RefreshBeforeExpirySeconds
		}
		res.privateEndpoint = gatewayTargetPrivateEndpointOf(v.Value.PrivateEndpoint)
	case *bacctypes.Oauth2ProviderConfigOutputMemberAtlassianOauth2ProviderConfig:
		res.clientId, discovery = v.Value.ClientId, v.Value.OauthDiscovery
	case *bacctypes.Oauth2ProviderConfigOutputMemberGithubOauth2ProviderConfig:
		res.clientId, discovery = v.Value.ClientId, v.Value.OauthDiscovery
	case *bacctypes.Oauth2ProviderConfigOutputMemberGoogleOauth2ProviderConfig:
		res.clientId, discovery = v.Value.ClientId, v.Value.OauthDiscovery
	case *bacctypes.Oauth2ProviderConfigOutputMemberIncludedOauth2ProviderConfig:
		res.clientId, discovery = v.Value.ClientId, v.Value.OauthDiscovery
	case *bacctypes.Oauth2ProviderConfigOutputMemberLinkedinOauth2ProviderConfig:
		res.clientId, discovery = v.Value.ClientId, v.Value.OauthDiscovery
	case *bacctypes.Oauth2ProviderConfigOutputMemberMicrosoftOauth2ProviderConfig:
		res.clientId, discovery = v.Value.ClientId, v.Value.OauthDiscovery
	case *bacctypes.Oauth2ProviderConfigOutputMemberSalesforceOauth2ProviderConfig:
		res.clientId, discovery = v.Value.ClientId, v.Value.OauthDiscovery
	case *bacctypes.Oauth2ProviderConfigOutputMemberSlackOauth2ProviderConfig:
		res.clientId, discovery = v.Value.ClientId, v.Value.OauthDiscovery
	}
	if d, ok := discovery.(*bacctypes.Oauth2DiscoveryMemberDiscoveryUrl); ok {
		res.discoveryUrl = d.Value
	}
	if res.clientId != nil && *res.clientId == "" {
		res.clientId = nil
	}
	return res
}

func (a *mqlAwsBedrockAgentCoreOauth2CredentialProvider) config() (*oauth2ProviderConfig, error) {
	detail, err := a.fetchDetail()
	if err != nil || detail == nil {
		return nil, err
	}
	c := oauth2ProviderConfigOf(detail.Oauth2ProviderConfigOutput)
	return &c, nil
}

func (a *mqlAwsBedrockAgentCoreOauth2CredentialProvider) clientId() (string, error) {
	c, err := a.config()
	if err != nil {
		return "", err
	}
	if c == nil || c.clientId == nil {
		a.ClientId.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *c.clientId, nil
}

func (a *mqlAwsBedrockAgentCoreOauth2CredentialProvider) discoveryUrlHost() (string, error) {
	c, err := a.config()
	if err != nil {
		return "", err
	}
	var host *string
	if c != nil {
		host, _ = urlHostScheme(c.discoveryUrl)
	}
	if host == nil {
		a.DiscoveryUrlHost.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *host, nil
}

func (a *mqlAwsBedrockAgentCoreOauth2CredentialProvider) discoveryUrlScheme() (string, error) {
	c, err := a.config()
	if err != nil {
		return "", err
	}
	var scheme *string
	if c != nil {
		_, scheme = urlHostScheme(c.discoveryUrl)
	}
	if scheme == nil {
		a.DiscoveryUrlScheme.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *scheme, nil
}

func (a *mqlAwsBedrockAgentCoreOauth2CredentialProvider) clientAuthenticationMethod() (string, error) {
	c, err := a.config()
	if err != nil {
		return "", err
	}
	if c == nil || c.clientAuthenticationMethod == nil {
		a.ClientAuthenticationMethod.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *c.clientAuthenticationMethod, nil
}

func (a *mqlAwsBedrockAgentCoreOauth2CredentialProvider) tokenRefreshBeforeExpirySeconds() (int64, error) {
	c, err := a.config()
	if err != nil {
		return 0, err
	}
	if c == nil || c.refreshBeforeExpirySeconds == nil {
		a.TokenRefreshBeforeExpirySeconds.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*c.refreshBeforeExpirySeconds), nil
}

func (a *mqlAwsBedrockAgentCoreOauth2CredentialProvider) privateEndpointType() (string, error) {
	c, err := a.config()
	if err != nil {
		return "", err
	}
	if c == nil || c.privateEndpoint.kind == "" {
		a.PrivateEndpointType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return c.privateEndpoint.kind, nil
}

func (a *mqlAwsBedrockAgentCoreOauth2CredentialProvider) privateEndpointVpc() (*mqlAwsVpc, error) {
	c, err := a.config()
	if err != nil {
		return nil, err
	}
	if c == nil || c.privateEndpoint.vpcId == "" {
		a.PrivateEndpointVpc.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsVpc, map[string]*llx.RawData{
		"id":     llx.StringData(c.privateEndpoint.vpcId),
		"region": llx.StringData(a.Region.Data),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsVpc), nil
}

// --- Identity: API-key credential providers ---

func (a *mqlAwsBedrockAgentCore) apiKeyCredentialProviders() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return a.collectJobs(a.agentCoreRegionTasks(conn, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.BedrockAgentCoreControl(region)
		res := []any{}
		paginator := bedrockagentcorecontrol.NewListApiKeyCredentialProvidersPaginator(svc, &bedrockagentcorecontrol.ListApiKeyCredentialProvidersInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, p := range page.CredentialProviders {
				mqlProvider, err := CreateResource(a.MqlRuntime, "aws.bedrock.agentCore.apiKeyCredentialProvider", map[string]*llx.RawData{
					"__id":      llx.StringDataPtr(p.CredentialProviderArn),
					"arn":       llx.StringDataPtr(p.CredentialProviderArn),
					"name":      llx.StringDataPtr(p.Name),
					"region":    llx.StringData(region),
					"createdAt": llx.TimeDataPtr(p.CreatedTime),
					"updatedAt": llx.TimeDataPtr(p.LastUpdatedTime),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlProvider)
			}
		}
		return res, nil
	}))
}

func (a *mqlAwsBedrockAgentCoreApiKeyCredentialProvider) id() (string, error) {
	return a.Arn.Data, nil
}

// --- Identity: workload identities ---

func (a *mqlAwsBedrockAgentCore) workloadIdentities() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return a.collectJobs(a.agentCoreRegionTasks(conn, func(ctx context.Context, region string) ([]any, error) {
		svc := conn.BedrockAgentCoreControl(region)
		res := []any{}
		paginator := bedrockagentcorecontrol.NewListWorkloadIdentitiesPaginator(svc, &bedrockagentcorecontrol.ListWorkloadIdentitiesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, w := range page.WorkloadIdentities {
				mqlIdentity, err := CreateResource(a.MqlRuntime, "aws.bedrock.agentCore.workloadIdentity", map[string]*llx.RawData{
					"__id":   llx.StringDataPtr(w.WorkloadIdentityArn),
					"arn":    llx.StringDataPtr(w.WorkloadIdentityArn),
					"name":   llx.StringDataPtr(w.Name),
					"region": llx.StringData(region),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, mqlIdentity)
			}
		}
		return res, nil
	}))
}

// initAwsBedrockAgentCoreWorkloadIdentity resolves a workload identity from its
// ARN. The region and name are both encoded in the ARN
// (arn:aws:bedrock-agentcore:<region>:<account>:workload-identity-directory/default/workload-identity/<name>),
// so a single ARN is enough to populate the resource without an API call.
func initAwsBedrockAgentCoreWorkloadIdentity(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	if args["arn"] == nil {
		return nil, nil, errors.New("arn required to resolve aws.bedrock.agentCore.workloadIdentity")
	}
	arnVal := args["arn"].Value.(string)

	if args["region"] == nil {
		if region, err := GetRegionFromArn(arnVal); err == nil && region != "" {
			args["region"] = llx.StringData(region)
		}
	}
	if args["name"] == nil {
		if _, name, ok := strings.CutLast(arnVal, "/"); ok && name != "" {
			args["name"] = llx.StringData(name)
		}
	}
	return args, nil, nil
}

func (a *mqlAwsBedrockAgentCoreWorkloadIdentity) id() (string, error) {
	return a.Arn.Data, nil
}

type mqlAwsBedrockAgentCoreRuntimeEndpointInternal struct {
	lazyTags
	agentCorePolicyCache
	// parent is the runtime whose endpoints() listed this endpoint.
	parent *mqlAwsBedrockAgentCoreRuntime
}

type mqlAwsBedrockAgentCoreOauth2CredentialProviderInternal struct {
	lazyTags
	cacheRegion string
	fetched     atomic.Bool
	fetchLock   sync.Mutex
	detail      *bedrockagentcorecontrol.GetOauth2CredentialProviderOutput
}

type mqlAwsBedrockAgentCoreApiKeyCredentialProviderInternal struct {
	lazyTags
}

type mqlAwsBedrockAgentCoreWorkloadIdentityInternal struct {
	lazyTags
}

func (a *mqlAwsBedrockAgentCoreGateway) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		arn := a.GetArn()
		if arn.Error != nil {
			return nil, arn.Error
		}
		return agentCoreTags(a.MqlRuntime, a.Region.Data, arn.Data)
	})
}

func (a *mqlAwsBedrockAgentCoreCapacityProvider) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return agentCoreTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockAgentCoreRuntime) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return agentCoreTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockAgentCoreRuntimeEndpoint) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return agentCoreTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockAgentCoreMemory) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return agentCoreTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockAgentCoreBrowser) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return agentCoreTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockAgentCoreCodeInterpreter) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return agentCoreTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockAgentCoreOauth2CredentialProvider) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return agentCoreTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockAgentCoreApiKeyCredentialProvider) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return agentCoreTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

func (a *mqlAwsBedrockAgentCoreWorkloadIdentity) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return agentCoreTags(a.MqlRuntime, a.Region.Data, a.Arn.Data)
	})
}

// agentCoreTags reads the tags of an AgentCore control-plane resource. The Get*
// responses declare a Tags member that the service leaves empty, so tags come
// from ListTagsForResource.
func agentCoreTags(runtime *plugin.Runtime, region, resourceArn string) (map[string]any, error) {
	if resourceArn == "" {
		return nil, errTagsUnreadable
	}
	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.BedrockAgentCoreControl(region)
	resp, err := svc.ListTagsForResource(context.Background(), &bedrockagentcorecontrol.ListTagsForResourceInput{ResourceArn: &resourceArn})
	if err != nil {
		if Is400AccessDeniedError(err) {
			if plugin.StructuredErrors() {
				return nil, llx.Forbidden(err, llx.WithPermissions("bedrock-agentcore:ListTagsForResource"))
			}
			return nil, errTagsUnreadable
		}
		return nil, err
	}
	return toInterfaceMap(resp.Tags), nil
}
