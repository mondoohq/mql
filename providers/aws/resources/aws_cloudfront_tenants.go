// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsCloudfront) distributionTenants() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Cloudfront("") // global service
	ctx := context.Background()

	res := []any{}
	paginator := cloudfront.NewListDistributionTenantsPaginator(svc, &cloudfront.ListDistributionTenantsInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("cloudfront:ListDistributionTenants"))
			}
			return nil, err
		}
		for _, tenant := range page.DistributionTenantList {
			mqlTenant, err := newMqlAwsCloudfrontDistributionTenant(a.MqlRuntime, tenant)
			if err != nil {
				return nil, err
			}
			res = append(res, mqlTenant)
		}
	}
	return res, nil
}

// cloudfrontTenantCustomizations flattens the tenant's overrides of the
// distribution settings. Every value is empty when the tenant overrides
// nothing.
type cloudfrontTenantCustomizations struct {
	certificateArn          string
	webAclArn               string
	webAclAction            *string
	geoRestriction          *string
	geoRestrictionLocations []string
}

func cloudfrontTenantCustomizationsOf(c *cftypes.Customizations) cloudfrontTenantCustomizations {
	res := cloudfrontTenantCustomizations{geoRestrictionLocations: []string{}}
	if c == nil {
		return res
	}
	if c.Certificate != nil {
		res.certificateArn = convert.ToValue(c.Certificate.Arn)
	}
	if c.WebAcl != nil {
		res.webAclArn = convert.ToValue(c.WebAcl.Arn)
		res.webAclAction = nonEmptyEnum(c.WebAcl.Action)
	}
	if c.GeoRestrictions != nil {
		res.geoRestriction = nonEmptyEnum(c.GeoRestrictions.RestrictionType)
		if c.GeoRestrictions.Locations != nil {
			res.geoRestrictionLocations = c.GeoRestrictions.Locations
		}
	}
	return res
}

func newMqlAwsCloudfrontDistributionTenant(runtime *plugin.Runtime, tenant cftypes.DistributionTenantSummary) (*mqlAwsCloudfrontDistributionTenant, error) {
	tenantArn := convert.ToValue(tenant.Arn)
	domains, err := cloudfrontTenantDomains(runtime, tenantArn, tenant.Domains)
	if err != nil {
		return nil, err
	}
	custom := cloudfrontTenantCustomizationsOf(tenant.Customizations)

	resource, err := CreateResource(runtime, "aws.cloudfront.distributionTenant",
		map[string]*llx.RawData{
			"__id":                    llx.StringData(tenantArn),
			"arn":                     llx.StringData(tenantArn),
			"id":                      llx.StringDataPtr(tenant.Id),
			"name":                    llx.StringDataPtr(tenant.Name),
			"status":                  llx.StringDataPtr(tenant.Status),
			"enabled":                 llx.BoolDataPtr(tenant.Enabled),
			"connectionGroupId":       llx.StringDataPtr(tenant.ConnectionGroupId),
			"domains":                 llx.ArrayData(domains, types.Resource("aws.cloudfront.distributionTenant.domain")),
			"webAclAction":            llx.StringDataPtr(custom.webAclAction),
			"geoRestrictionType":      llx.StringDataPtr(custom.geoRestriction),
			"geoRestrictionLocations": llx.ArrayData(convert.SliceAnyToInterface(custom.geoRestrictionLocations), types.String),
			"createdAt":               llx.TimeDataPtr(tenant.CreatedTime),
			"lastModifiedAt":          llx.TimeDataPtr(tenant.LastModifiedTime),
		})
	if err != nil {
		return nil, err
	}
	mqlTenant := resource.(*mqlAwsCloudfrontDistributionTenant)
	mqlTenant.cacheDistributionId = convert.ToValue(tenant.DistributionId)
	mqlTenant.cacheCertificateArn = custom.certificateArn
	mqlTenant.cacheWebAclArn = custom.webAclArn
	return mqlTenant, nil
}

func cloudfrontTenantDomains(runtime *plugin.Runtime, tenantArn string, domains []cftypes.DomainResult) ([]any, error) {
	res := make([]any, 0, len(domains))
	for _, d := range domains {
		domain := convert.ToValue(d.Domain)
		mqlDomain, err := CreateResource(runtime, "aws.cloudfront.distributionTenant.domain",
			map[string]*llx.RawData{
				"__id":             llx.StringData(tenantArn + "/domain/" + domain),
				"domain":           llx.StringData(domain),
				"status":           llx.StringDataPtr(nonEmptyEnum(d.Status)),
				"statusReasonCode": llx.StringDataPtr(nonEmptyEnum(d.StatusReasonCode)),
				"statusReason":     llx.StringDataPtr(d.StatusReason),
				"serveOn":          llx.StringDataPtr(nonEmptyEnum(d.ServeOn)),
			})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlDomain)
	}
	return res, nil
}

type mqlAwsCloudfrontDistributionTenantInternal struct {
	cacheDistributionId string
	cacheCertificateArn string
	cacheWebAclArn      string

	detailLock    sync.Mutex
	detailFetched bool
	detail        *cftypes.DistributionTenant
	detailErr     error
}

func (a *mqlAwsCloudfrontDistributionTenant) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsCloudfrontDistributionTenantDomain) id() (string, error) {
	return a.__id, nil
}

// fetchDetail reads the tenant with GetDistributionTenant, which carries the
// parameters and tags the list call leaves out.
func (a *mqlAwsCloudfrontDistributionTenant) fetchDetail() (*cftypes.DistributionTenant, error) {
	a.detailLock.Lock()
	defer a.detailLock.Unlock()
	if a.detailFetched {
		return a.detail, a.detailErr
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	id := a.Id.Data
	out, err := conn.Cloudfront("").GetDistributionTenant(context.Background(), &cloudfront.GetDistributionTenantInput{Identifier: &id})
	a.detailFetched = true
	if err != nil {
		if Is400AccessDeniedError(err) {
			err = llx.Forbidden(err, llx.WithPermissions("cloudfront:GetDistributionTenant"))
		}
		a.detailErr = err
		return nil, err
	}
	a.detail = out.DistributionTenant
	return a.detail, nil
}

func (a *mqlAwsCloudfrontDistributionTenant) parameters() (map[string]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := map[string]any{}
	if detail == nil {
		return res, nil
	}
	for _, p := range detail.Parameters {
		if p.Name == nil {
			continue
		}
		res[*p.Name] = convert.ToValue(p.Value)
	}
	return res, nil
}

func (a *mqlAwsCloudfrontDistributionTenant) tags() (map[string]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail == nil || detail.Tags == nil {
		return map[string]any{}, nil
	}
	return tagsToMap(detail.Tags.Items,
		func(t cftypes.Tag) *string { return t.Key },
		func(t cftypes.Tag) *string { return t.Value }), nil
}

func (a *mqlAwsCloudfrontDistributionTenant) distribution() (*mqlAwsCloudfrontDistribution, error) {
	if a.cacheDistributionId == "" {
		a.Distribution.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	obj, err := CreateResource(a.MqlRuntime, "aws.cloudfront", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	dists := obj.(*mqlAwsCloudfront).GetDistributions()
	if dists.Error != nil {
		return nil, dists.Error
	}
	for _, d := range dists.Data {
		dist := d.(*mqlAwsCloudfrontDistribution)
		if dist.Id.Data == a.cacheDistributionId {
			return dist, nil
		}
	}
	a.Distribution.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlAwsCloudfrontDistributionTenant) certificate() (*mqlAwsAcmCertificate, error) {
	if a.cacheCertificateArn == "" {
		a.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	mqlCert, err := NewResource(a.MqlRuntime, ResourceAwsAcmCertificate,
		map[string]*llx.RawData{"arn": llx.StringData(a.cacheCertificateArn)})
	if err != nil {
		return nil, err
	}
	return mqlCert.(*mqlAwsAcmCertificate), nil
}

func (a *mqlAwsCloudfrontDistributionTenant) webAcl() (*mqlAwsWafAcl, error) {
	if !strings.HasPrefix(a.cacheWebAclArn, "arn:") {
		a.WebAcl.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "aws.waf.acl",
		map[string]*llx.RawData{"arn": llx.StringData(a.cacheWebAclArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsWafAcl), nil
}

func (a *mqlAwsCloudfrontDistribution) tenants() ([]any, error) {
	obj, err := CreateResource(a.MqlRuntime, "aws.cloudfront", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	tenants := obj.(*mqlAwsCloudfront).GetDistributionTenants()
	if tenants.Error != nil {
		return nil, tenants.Error
	}
	res := []any{}
	for _, t := range tenants.Data {
		tenant := t.(*mqlAwsCloudfrontDistributionTenant)
		if tenant.cacheDistributionId != "" && tenant.cacheDistributionId == a.Id.Data {
			res = append(res, tenant)
		}
	}
	return res, nil
}
