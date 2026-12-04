// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"
	"sync/atomic"

	"github.com/aws/aws-sdk-go-v2/service/agentregistrycontrol"
	artypes "github.com/aws/aws-sdk-go-v2/service/agentregistrycontrol/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
)

func (a *mqlAwsAgentRegistry) id() (string, error) {
	return "aws.agentRegistry", nil
}

// --- Registries ---

type mqlAwsAgentRegistryRegistryInternal struct {
	fetchLock sync.Mutex
	fetched   atomic.Bool
	detail    *agentregistrycontrol.GetRegistryOutput
}

func (a *mqlAwsAgentRegistry) registries() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}
	jobs := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		jobs = append(jobs, jobpool.NewJob(func() (jobpool.JobResult, error) {
			res, err := a.registriesInRegion(context.Background(), conn, region)
			if err != nil {
				if Is400AccessDeniedError(err) {
					log.Warn().Str("region", region).Msg("error accessing region for AWS Agent Registry API")
					return []any{}, nil
				}
				if IsServiceNotAvailableInRegionError(err) {
					log.Debug().Str("region", region).Msg("agent registry is not available in region")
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

func (a *mqlAwsAgentRegistry) registriesInRegion(ctx context.Context, conn *connection.AwsConnection, region string) ([]any, error) {
	svc := conn.AgentRegistryControl(region)
	res := []any{}
	paginator := agentregistrycontrol.NewListRegistriesPaginator(svc, &agentregistrycontrol.ListRegistriesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, r := range page.Registries {
			mqlReg, err := CreateResource(a.MqlRuntime, ResourceAwsAgentRegistryRegistry, map[string]*llx.RawData{
				"__id":           llx.StringDataPtr(r.RegistryArn),
				"arn":            llx.StringDataPtr(r.RegistryArn),
				"id":             llx.StringDataPtr(r.RegistryId),
				"name":           llx.StringDataPtr(r.Name),
				"region":         llx.StringData(region),
				"status":         llx.StringData(string(r.Status)),
				"statusReason":   llx.StringDataPtr(r.StatusReason),
				"description":    llx.StringDataPtr(r.Description),
				"authorizerType": llx.StringData(agentRegistryAuthorizerType(r.DiscoveryConfiguration)),
				"createdAt":      llx.TimeDataPtr(r.CreatedAt),
				"updatedAt":      llx.TimeDataPtr(r.UpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlReg)
		}
	}
	return res, nil
}

// fetchDetail reads GetRegistry once. ListRegistries omits the approval,
// authorizer, and encryption configuration.
func (a *mqlAwsAgentRegistryRegistry) fetchDetail() (*agentregistrycontrol.GetRegistryOutput, error) {
	if a.fetched.Load() {
		return a.detail, nil
	}
	a.fetchLock.Lock()
	defer a.fetchLock.Unlock()
	if a.fetched.Load() {
		return a.detail, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.AgentRegistryControl(a.Region.Data)
	registryId := a.Id.Data
	detail, err := svc.GetRegistry(context.Background(), &agentregistrycontrol.GetRegistryInput{RegistryId: &registryId})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("agent-registry:GetRegistry"))
		}
		return nil, err
	}
	a.detail = detail
	a.fetched.Store(true)
	return a.detail, nil
}

func (a *mqlAwsAgentRegistryRegistry) autoApprovalRules() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return agentRegistryAutoApprovalRules(detail.ApprovalConfiguration), nil
}

func (a *mqlAwsAgentRegistryRegistry) jwtAuthorizer() (*artypes.CustomJWTAuthorizerConfiguration, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	return agentRegistryJWTAuthorizer(detail.DiscoveryConfiguration), nil
}

func (a *mqlAwsAgentRegistryRegistry) authorizerDiscoveryUrl() (string, error) {
	jwt, err := a.jwtAuthorizer()
	if err != nil {
		return "", err
	}
	if jwt == nil || jwt.DiscoveryUrl == nil {
		a.AuthorizerDiscoveryUrl.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *jwt.DiscoveryUrl, nil
}

// jwtList returns one of the JWT authorizer's lists, or null when the registry
// has no custom JWT authorizer.
func (a *mqlAwsAgentRegistryRegistry) jwtList(field *plugin.TValue[[]any], pick func(*artypes.CustomJWTAuthorizerConfiguration) []string) ([]any, error) {
	jwt, err := a.jwtAuthorizer()
	if err != nil {
		return nil, err
	}
	if jwt == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return stringsToArrayData(pick(jwt)), nil
}

func (a *mqlAwsAgentRegistryRegistry) allowedClients() ([]any, error) {
	return a.jwtList(&a.AllowedClients, func(j *artypes.CustomJWTAuthorizerConfiguration) []string { return j.AllowedClients })
}

func (a *mqlAwsAgentRegistryRegistry) allowedAudiences() ([]any, error) {
	return a.jwtList(&a.AllowedAudiences, func(j *artypes.CustomJWTAuthorizerConfiguration) []string { return j.AllowedAudience })
}

func (a *mqlAwsAgentRegistryRegistry) allowedScopes() ([]any, error) {
	return a.jwtList(&a.AllowedScopes, func(j *artypes.CustomJWTAuthorizerConfiguration) []string { return j.AllowedScopes })
}

func (a *mqlAwsAgentRegistryRegistry) kmsKey() (*mqlAwsKmsKey, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail.EncryptionConfiguration == nil || convert.ToValue(detail.EncryptionConfiguration.KmsKeyArn) == "" {
		a.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsKmsKey, map[string]*llx.RawData{
		"arn": llx.StringDataPtr(detail.EncryptionConfiguration.KmsKeyArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

func (a *mqlAwsAgentRegistryRegistry) tags() (map[string]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.AgentRegistryControl(a.Region.Data)
	arn := a.Arn.Data
	out, err := svc.ListTagsForResource(context.Background(), &agentregistrycontrol.ListTagsForResourceInput{
		ResourceArn: &arn,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("agent-registry:ListTagsForResource"))
		}
		return nil, err
	}
	return toInterfaceMap(out.Tags), nil
}

func (a *mqlAwsAgentRegistryRegistry) records() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.AgentRegistryControl(a.Region.Data)
	registryId := a.Id.Data
	res := []any{}
	paginator := agentregistrycontrol.NewListRegistryRecordsPaginator(svc, &agentregistrycontrol.ListRegistryRecordsInput{
		RegistryId: &registryId,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("agent-registry:ListRegistryRecords"))
			}
			return nil, err
		}
		for _, r := range page.RegistryRecords {
			mqlRec, err := CreateResource(a.MqlRuntime, ResourceAwsAgentRegistryRegistryRecord, map[string]*llx.RawData{
				"__id":                   llx.StringDataPtr(r.RecordArn),
				"arn":                    llx.StringDataPtr(r.RecordArn),
				"id":                     llx.StringDataPtr(r.RecordId),
				"name":                   llx.StringDataPtr(r.Name),
				"displayName":            llx.StringDataPtr(r.DisplayName),
				"recordType":             llx.StringData(string(r.RecordType)),
				"status":                 llx.StringData(string(r.Status)),
				"recordVersion":          llx.StringDataPtr(r.RecordVersion),
				"description":            llx.StringDataPtr(r.Description),
				"createdByAccountId":     llx.StringDataPtr(r.CreatedBy),
				"createdByAutoDetection": llx.BoolDataPtr(r.CreatedByAutoDetection),
				"quarantineStatus":       llx.StringData(string(r.QuarantineStatus)),
				"createdAt":              llx.TimeDataPtr(r.CreatedAt),
				"updatedAt":              llx.TimeDataPtr(r.UpdatedAt),
			})
			if err != nil {
				return nil, err
			}
			res = append(res, mqlRec)
		}
	}
	return res, nil
}

// agentRegistryAuthorizerType returns the registry's authorizer type, empty
// when the discovery configuration is absent.
func agentRegistryAuthorizerType(cfg *artypes.DiscoveryConfiguration) string {
	if cfg == nil {
		return ""
	}
	return string(cfg.AuthorizerType)
}

// agentRegistryJWTAuthorizer returns the custom JWT authorizer from a
// registry's discovery configuration, or nil when the registry authenticates
// callers with IAM.
func agentRegistryJWTAuthorizer(cfg *artypes.DiscoveryConfiguration) *artypes.CustomJWTAuthorizerConfiguration {
	if cfg == nil {
		return nil
	}
	if v, ok := cfg.AuthorizerConfiguration.(*artypes.AuthorizerConfigurationMemberCustomJWTAuthorizer); ok {
		return &v.Value
	}
	return nil
}

// agentRegistryAutoApprovalRules returns the registry's auto-approval rules.
// An absent approval configuration means every record needs manual review,
// the same as an empty rule list.
func agentRegistryAutoApprovalRules(cfg *artypes.ApprovalConfiguration) []any {
	res := []any{}
	if cfg == nil {
		return res
	}
	for _, r := range cfg.AutoApprovalRules {
		res = append(res, string(r))
	}
	return res
}
