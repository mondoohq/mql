// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/securityhub"
	shtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
)

// securityHubRegional collects one Security Hub listing across the regions in
// scope. A region that refuses the call, or where Security Hub is not enabled,
// contributes nothing.
func securityHubRegional(runtime *plugin.Runtime, what string, list func(ctx context.Context, svc *securityhub.Client, region string) ([]any, error)) ([]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	regions, err := conn.Regions()
	if err != nil {
		return nil, err
	}
	tasks := make([]*jobpool.Job, 0, len(regions))
	for _, region := range regions {
		tasks = append(tasks, jobpool.NewJob(func() (jobpool.JobResult, error) {
			res, err := list(context.Background(), conn.Securityhub(region), region)
			if err != nil {
				if Is400AccessDeniedError(err) {
					log.Warn().Str("region", region).Msg("error accessing region for AWS Security Hub " + what)
					return nil, nil
				}
				if isSecurityHubV2NotEnabled(err) || IsServiceNotAvailableInRegionError(err) {
					return nil, nil
				}
				return nil, err
			}
			return jobpool.JobResult(res), nil
		}))
	}
	pool := jobpool.CreatePool(tasks, 5)
	pool.Run()
	if pool.HasErrors() {
		return nil, pool.GetErrors()
	}
	res := []any{}
	for _, job := range pool.Jobs {
		if job.Result != nil {
			res = append(res, job.Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsSecurityhub) providerTenants() ([]any, error) {
	return securityHubRegional(a.MqlRuntime, "provider tenants", func(ctx context.Context, svc *securityhub.Client, region string) ([]any, error) {
		res := []any{}
		paginator := securityhub.NewListProviderTenantsPaginator(svc, &securityhub.ListProviderTenantsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, t := range page.ProviderTenants {
				r, err := CreateResource(a.MqlRuntime, "aws.securityhub.providerTenant", map[string]*llx.RawData{
					"__id":         llx.StringDataPtr(t.TenantArn),
					"arn":          llx.StringDataPtr(t.TenantArn),
					"id":           llx.StringDataPtr(t.TenantId),
					"region":       llx.StringData(region),
					"productId":    llx.StringDataPtr(t.ProductId),
					"status":       llx.StringData(string(t.TenantStatus)),
					"statusReason": llx.StringDataPtr(t.TenantStatusReason),
					"createdAt":    llx.TimeDataPtr(t.CreatedAt),
					"updatedAt":    llx.TimeDataPtr(t.UpdatedAt),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, r)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsSecurityhub) providerDeployments() ([]any, error) {
	return securityHubRegional(a.MqlRuntime, "provider deployments", func(ctx context.Context, svc *securityhub.Client, region string) ([]any, error) {
		res := []any{}
		paginator := securityhub.NewListProviderDeploymentsPaginator(svc, &securityhub.ListProviderDeploymentsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, d := range page.ProviderDeployments {
				r, err := CreateResource(a.MqlRuntime, "aws.securityhub.providerDeployment", map[string]*llx.RawData{
					"__id":                  llx.StringDataPtr(d.DeploymentArn),
					"arn":                   llx.StringDataPtr(d.DeploymentArn),
					"id":                    llx.StringDataPtr(d.DeploymentId),
					"region":                llx.StringData(region),
					"productId":             llx.StringDataPtr(d.ProductId),
					"capabilityId":          llx.StringDataPtr(d.CapabilityId),
					"capabilityVersion":     llx.StringDataPtr(d.CapabilityVersion),
					"autoDeploymentEnabled": llx.BoolData(d.AutoDeploymentMode == shtypes.AutoDeploymentModeEnabled),
					"status":                llx.StringData(string(d.DeploymentStatus)),
					"createdAt":             llx.TimeDataPtr(d.CreatedAt),
					"updatedAt":             llx.TimeDataPtr(d.UpdatedAt),
					"startedAt":             llx.TimeDataPtr(d.StartedAt),
				})
				if err != nil {
					return nil, err
				}
				r.(*mqlAwsSecurityhubProviderDeployment).cacheTenantID = convert.ToValue(d.TenantId)
				res = append(res, r)
			}
		}
		return res, nil
	})
}

type mqlAwsSecurityhubProviderDeploymentInternal struct {
	cacheTenantID string
	detailLock    sync.Mutex
	detail        *securityhub.GetProviderDeploymentOutput
	// detailDenied is the refusal of the detail call, kept so that the other
	// fields don't repeat it.
	detailDenied error
}

func (a *mqlAwsSecurityhubProviderDeployment) fetchDetail() (*securityhub.GetProviderDeploymentOutput, error) {
	a.detailLock.Lock()
	defer a.detailLock.Unlock()
	if a.detail != nil || a.detailDenied != nil {
		return a.detail, a.detailDenied
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	out, err := conn.Securityhub(a.Region.Data).GetProviderDeployment(context.Background(), &securityhub.GetProviderDeploymentInput{
		DeploymentId: &a.Id.Data,
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			a.detailDenied = err
		}
		return nil, err
	}
	a.detail = out
	return out, nil
}

const permGetProviderDeployment = "securityhub:GetProviderDeployment"

func (a *mqlAwsSecurityhubProviderDeployment) tenant() (*mqlAwsSecurityhubProviderTenant, error) {
	root, err := CreateResource(a.MqlRuntime, "aws.securityhub", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	tenants := root.(*mqlAwsSecurityhub).GetProviderTenants()
	if tenants.Error != nil {
		return nil, tenants.Error
	}
	for _, raw := range tenants.Data {
		t := raw.(*mqlAwsSecurityhubProviderTenant)
		if t.Id.Data == a.cacheTenantID && t.Region.Data == a.Region.Data {
			return t, nil
		}
	}
	a.Tenant.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAwsSecurityhubProviderDeployment) statusReason() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, permGetProviderDeployment, &a.StatusReason)
	}
	if detail.DeploymentStatusReason == nil {
		a.StatusReason.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *detail.DeploymentStatusReason, nil
}

func (a *mqlAwsSecurityhubProviderDeployment) targetType() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, permGetProviderDeployment, &a.TargetType)
	}
	if detail.DeploymentTargets == nil {
		a.TargetType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(detail.DeploymentTargets.TargetType), nil
}

func (a *mqlAwsSecurityhubProviderDeployment) targetOrganizationalUnitIds() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, permGetProviderDeployment, &a.TargetOrganizationalUnitIds)
	}
	if detail.DeploymentTargets == nil {
		return []any{}, nil
	}
	return stringsToAnyArray(detail.DeploymentTargets.OrganizationalUnitIds), nil
}

func (a *mqlAwsSecurityhubProviderDeployment) targetRegions() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, permGetProviderDeployment, &a.TargetRegions)
	}
	return stringsToAnyArray(detail.TargetRegions), nil
}

func (a *mqlAwsSecurityhubProviderDeployment) invokerRole() (*mqlAwsIamRole, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, permGetProviderDeployment, &a.InvokerRole)
	}
	if convert.ToValue(detail.InvokerRoleArn) == "" {
		a.InvokerRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	role, err := NewResource(a.MqlRuntime, ResourceAwsIamRole, map[string]*llx.RawData{
		"arn": llx.StringDataPtr(detail.InvokerRoleArn),
	})
	if err != nil {
		return nil, err
	}
	return role.(*mqlAwsIamRole), nil
}

// cloudformationStackRef splits a stack ARN,
// arn:aws:cloudformation:<region>:<account>:stack/<name>/<id>, into its region
// and stack name. Both are empty for anything else.
func cloudformationStackRef(arn string) (region, name string) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[2] != "cloudformation" {
		return "", ""
	}
	path := strings.Split(parts[5], "/")
	if len(path) < 2 || path[0] != "stack" {
		return "", ""
	}
	return parts[3], path[1]
}

func (a *mqlAwsSecurityhubProviderDeployment) cloudformationStack() (*mqlAwsCloudformationStack, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, permGetProviderDeployment, &a.CloudformationStack)
	}
	region, name := cloudformationStackRef(convert.ToValue(detail.DeploymentResourceArn))
	if name != "" {
		stack, err := cloudformationStackForTags(a.MqlRuntime, region, map[string]any{"aws:cloudformation:stack-name": name})
		if err != nil {
			return nil, err
		}
		if stack != nil {
			return stack, nil
		}
	}
	a.CloudformationStack.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
