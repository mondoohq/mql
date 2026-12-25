// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	"github.com/aws/aws-sdk-go-v2/service/apigateway/types"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"

	mqltypes "go.mondoo.com/mql/types"
)

// apigatewayDomainNameArnPattern is the ARN API Gateway gives a public custom
// domain name. It is used only when the API leaves domainNameArn empty.
const apigatewayDomainNameArnPattern = "arn:aws:apigateway:%s::/domainnames/%s"

type mqlAwsApigatewayInternal struct {
	regionDomainsLock sync.Mutex
	regionDomains     map[string]*apigatewayRegionDomains
}

// apigatewayRegionDomains holds the custom domain names of one Region and the
// APIs they route to. Every REST API in the Region is answered from it, as API
// Gateway throttles these reads hard.
type apigatewayRegionDomains struct {
	lock    sync.Mutex
	listed  bool
	listErr error
	domains []*apigatewayDomainRoutes
}

// apigatewayDomainRoutes is one custom domain name and, once read, the ids of
// the APIs it routes to.
type apigatewayDomainRoutes struct {
	domain types.DomainName
	read   bool
	apiIds map[string]struct{}
	err    error
}

// domainsRoutingTo returns the custom domain names of the region that route to
// the API, the public ones only unless includePrivate is set. It asks the API
// directly rather than reading domainNames, which leaves out the domain names a
// tag filter excludes. A refused read does not stop it: the first refusal is
// returned once every other domain name was read. With an error, the domain
// names found up to that point are returned too.
func (a *mqlAwsApigateway) domainsRoutingTo(region, apiId string, includePrivate bool) ([]types.DomainName, error) {
	a.regionDomainsLock.Lock()
	cached, ok := a.regionDomains[region]
	if !ok {
		cached = &apigatewayRegionDomains{}
		if a.regionDomains == nil {
			a.regionDomains = map[string]*apigatewayRegionDomains{}
		}
		a.regionDomains[region] = cached
	}
	a.regionDomainsLock.Unlock()

	cached.lock.Lock()
	defer cached.lock.Unlock()
	ctx := context.Background()
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	if !cached.listed {
		cached.listErr = cached.list(ctx, conn.Apigateway(region))
		cached.listed = true
	}

	var found []types.DomainName
	var refused error
	for _, d := range cached.domains {
		if !includePrivate && !apigatewayDomainIsPublic(d.domain) {
			continue
		}
		if !d.read {
			d.apiIds = map[string]struct{}{}
			d.err = collectDomainApis(ctx, conn.Apigateway(region), conn.Apigatewayv2(region), d.domain, d.apiIds)
			d.read = true
		}
		if _, ok := d.apiIds[apiId]; ok {
			found = append(found, d.domain)
		}
		if d.err != nil && !errors.Is(d.err, llx.ErrForbidden) {
			return found, d.err
		}
		if refused == nil {
			refused = d.err
		}
	}
	if cached.listErr != nil {
		return found, cached.listErr
	}
	return found, refused
}

// list reads the region's custom domain names. With an error, the pages read
// up to that point are kept.
func (r *apigatewayRegionDomains) list(ctx context.Context, svc *apigateway.Client) error {
	paginator := apigateway.NewGetDomainNamesPaginator(svc, &apigateway.GetDomainNamesInput{})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return llx.Forbidden(err, llx.WithPermissions("apigateway:GET"))
			}
			return err
		}
		for _, dn := range page.Items {
			r.domains = append(r.domains, &apigatewayDomainRoutes{domain: dn})
		}
	}
	return nil
}

// customDomains lists the custom domain names that route to the API. A list
// with a read missing is not reported as if it were complete.
func (a *mqlAwsApigatewayRestapi) customDomains() ([]any, error) {
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsApigateway, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	domains, err := obj.(*mqlAwsApigateway).domainsRoutingTo(a.Region.Data, a.Id.Data, true)
	if err != nil {
		if plugin.StructuredErrors() || !errors.Is(err, llx.ErrForbidden) {
			return nil, err
		}
		a.CustomDomains.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := []any{}
	for _, dn := range domains {
		mqlDn, err := newMqlApigatewayDomainName(a.MqlRuntime, a.Region.Data, dn)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlDn)
	}
	return res, nil
}

// collectDomainApis adds the ids of the APIs one custom domain name routes to.
// It routes through its API mappings, its routing rules, or both, as its
// routing mode says. The mappings come from the v2 API, which also manages the
// ones with several path levels, except for a private domain name: that one
// shares its host name with others and only the v1 API takes its id.
func collectDomainApis(ctx context.Context, v1 *apigateway.Client, svc *apigatewayv2.Client, dn types.DomainName, ids map[string]struct{}) error {
	var domainNameId *string
	if convert.ToValue(dn.DomainNameId) != "" {
		domainNameId = dn.DomainNameId
	}
	if dn.RoutingMode != types.RoutingModeRoutingRuleOnly && domainNameId != nil {
		paginator := apigateway.NewGetBasePathMappingsPaginator(v1, &apigateway.GetBasePathMappingsInput{
			DomainName: dn.DomainName, DomainNameId: domainNameId,
		})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				if Is400AccessDeniedError(err) {
					return llx.Forbidden(err, llx.WithPermissions("apigateway:GET"))
				}
				return err
			}
			for _, m := range page.Items {
				ids[convert.ToValue(m.RestApiId)] = struct{}{}
			}
		}
	} else if dn.RoutingMode != types.RoutingModeRoutingRuleOnly {
		input := &apigatewayv2.GetApiMappingsInput{DomainName: dn.DomainName}
		for {
			out, err := svc.GetApiMappings(ctx, input)
			if err != nil {
				if Is400AccessDeniedError(err) {
					return llx.Forbidden(err, llx.WithPermissions("apigateway:GET"))
				}
				return err
			}
			for _, m := range out.Items {
				ids[convert.ToValue(m.ApiId)] = struct{}{}
			}
			if convert.ToValue(out.NextToken) == "" {
				break
			}
			input.NextToken = out.NextToken
		}
	}

	if dn.RoutingMode != types.RoutingModeRoutingRuleOnly && dn.RoutingMode != types.RoutingModeRoutingRuleThenBasePathMapping {
		return nil
	}
	input := &apigatewayv2.ListRoutingRulesInput{DomainName: dn.DomainName, DomainNameId: domainNameId}
	for {
		out, err := svc.ListRoutingRules(ctx, input)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return llx.Forbidden(err, llx.WithPermissions("apigateway:ListRoutingRules"))
			}
			return err
		}
		for _, rule := range out.RoutingRules {
			for _, action := range rule.Actions {
				if action.InvokeApi != nil {
					ids[convert.ToValue(action.InvokeApi.ApiId)] = struct{}{}
				}
			}
		}
		if convert.ToValue(out.NextToken) == "" {
			return nil
		}
		input.NextToken = out.NextToken
	}
}

// apigatewayDomainIsPublic reports whether a custom domain name has an endpoint
// on the internet, EDGE or REGIONAL.
func apigatewayDomainIsPublic(dn types.DomainName) bool {
	return dn.EndpointConfiguration != nil &&
		(slices.Contains(dn.EndpointConfiguration.Types, types.EndpointTypeEdge) ||
			slices.Contains(dn.EndpointConfiguration.Types, types.EndpointTypeRegional))
}

type mqlAwsApigatewayDomainNameInternal struct {
	cacheCertificateArn                      *string
	cacheRegionalCertificateArn              *string
	cacheOwnershipVerificationCertificateArn *string
}

func (a *mqlAwsApigateway) domainNames() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "apigateway", func(ctx context.Context, region string) ([]any, error) {
		log.Debug().Msgf("apigateway>domainNames>calling aws with region %s", region)
		svc := conn.Apigateway(region)
		res := []any{}
		paginator := apigateway.NewGetDomainNamesPaginator(svc, &apigateway.GetDomainNamesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, dn := range page.Items {
				if conn.Filters.General.IsFilteredOutByTags(dn.Tags) {
					log.Debug().Interface("domainName", dn.DomainName).Msg("skipping api gateway domain name due to filters")
					continue
				}
				mqlDn, err := newMqlApigatewayDomainName(a.MqlRuntime, region, dn)
				if err != nil {
					return nil, err
				}
				res = append(res, mqlDn)
			}
		}
		return res, nil
	})
}

func newMqlApigatewayDomainName(runtime *plugin.Runtime, region string, dn types.DomainName) (*mqlAwsApigatewayDomainName, error) {
	res, err := CreateResource(runtime, ResourceAwsApigatewayDomainName, apigatewayDomainNameArgs(region, dn))
	if err != nil {
		return nil, err
	}
	r := res.(*mqlAwsApigatewayDomainName)
	r.cacheCertificateArn = dn.CertificateArn
	r.cacheRegionalCertificateArn = dn.RegionalCertificateArn
	r.cacheOwnershipVerificationCertificateArn = dn.OwnershipVerificationCertificateArn
	return r, nil
}

// apigatewayDomainNameArgs maps one GetDomainNames item to the resource's
// fields. Optional values the API leaves out stay null.
func apigatewayDomainNameArgs(region string, dn types.DomainName) map[string]*llx.RawData {
	domainArn := convert.ToValue(dn.DomainNameArn)
	if domainArn == "" {
		domainArn = fmt.Sprintf(apigatewayDomainNameArnPattern, region, convert.ToValue(dn.DomainName))
	}

	endpointTypes := []any{}
	ipAddressType := llx.NilData
	if dn.EndpointConfiguration != nil {
		for _, t := range dn.EndpointConfiguration.Types {
			endpointTypes = append(endpointTypes, string(t))
		}
		if dn.EndpointConfiguration.IpAddressType != "" {
			ipAddressType = llx.StringData(string(dn.EndpointConfiguration.IpAddressType))
		}
	}

	truststoreUri := llx.NilData
	truststoreVersion := llx.NilData
	truststoreWarnings := llx.NilData
	if dn.MutualTlsAuthentication != nil {
		truststoreUri = llx.StringDataPtr(dn.MutualTlsAuthentication.TruststoreUri)
		truststoreVersion = llx.StringDataPtr(dn.MutualTlsAuthentication.TruststoreVersion)
		truststoreWarnings = llx.ArrayData(convert.SliceAnyToInterface(dn.MutualTlsAuthentication.TruststoreWarnings), mqltypes.String)
	}

	return map[string]*llx.RawData{
		"__id":                        llx.StringData(domainArn),
		"arn":                         llx.StringData(domainArn),
		"domainName":                  llx.StringDataPtr(dn.DomainName),
		"domainNameId":                llx.StringData(convert.ToValue(dn.DomainNameId)),
		"region":                      llx.StringData(region),
		"securityPolicy":              llx.StringData(string(dn.SecurityPolicy)),
		"endpointAccessMode":          llx.StringData(string(dn.EndpointAccessMode)),
		"endpointTypes":               llx.ArrayData(endpointTypes, mqltypes.String),
		"ipAddressType":               ipAddressType,
		"domainNameStatus":            llx.StringData(string(dn.DomainNameStatus)),
		"domainNameStatusMessage":     llx.StringDataPtr(dn.DomainNameStatusMessage),
		"routingMode":                 llx.StringData(string(dn.RoutingMode)),
		"certificateName":             llx.StringDataPtr(dn.CertificateName),
		"certificateUploadDate":       llx.TimeDataPtr(dn.CertificateUploadDate),
		"regionalCertificateName":     llx.StringDataPtr(dn.RegionalCertificateName),
		"regionalDomainName":          llx.StringDataPtr(dn.RegionalDomainName),
		"distributionDomainName":      llx.StringDataPtr(dn.DistributionDomainName),
		"mutualTlsTruststoreUri":      truststoreUri,
		"mutualTlsTruststoreVersion":  truststoreVersion,
		"mutualTlsTruststoreWarnings": truststoreWarnings,
		"tags":                        llx.MapData(toInterfaceMap(dn.Tags), mqltypes.String),
	}
}

func (a *mqlAwsApigatewayDomainName) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsApigatewayDomainName) certificate() (*mqlAwsAcmCertificate, error) {
	return apigatewayAcmCertificate(a.MqlRuntime, a.cacheCertificateArn, &a.Certificate)
}

func (a *mqlAwsApigatewayDomainName) regionalCertificate() (*mqlAwsAcmCertificate, error) {
	return apigatewayAcmCertificate(a.MqlRuntime, a.cacheRegionalCertificateArn, &a.RegionalCertificate)
}

func (a *mqlAwsApigatewayDomainName) ownershipVerificationCertificate() (*mqlAwsAcmCertificate, error) {
	return apigatewayAcmCertificate(a.MqlRuntime, a.cacheOwnershipVerificationCertificateArn, &a.OwnershipVerificationCertificate)
}

type mqlAwsApigatewayDomainNameBasePathMappingInternal struct {
	cacheRegion    string
	cacheRestApiId string
	cacheStage     string
}

func (a *mqlAwsApigatewayDomainName) basePathMappings() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.Apigateway(a.Region.Data)
	ctx := context.Background()

	input := &apigateway.GetBasePathMappingsInput{DomainName: &a.DomainName.Data}
	// A private custom domain name shares its host name with others and is
	// identified by its id as well.
	if a.DomainNameId.Data != "" {
		input.DomainNameId = &a.DomainNameId.Data
	}

	res := []any{}
	paginator := apigateway.NewGetBasePathMappingsPaginator(svc, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				return nil, llx.Forbidden(err, llx.WithPermissions("apigateway:GET"))
			}
			return nil, err
		}
		for _, m := range page.Items {
			mqlMapping, err := CreateResource(a.MqlRuntime, ResourceAwsApigatewayDomainNameBasePathMapping,
				apigatewayBasePathMappingArgs(a.Arn.Data, m))
			if err != nil {
				return nil, err
			}
			mapping := mqlMapping.(*mqlAwsApigatewayDomainNameBasePathMapping)
			mapping.cacheRegion = a.Region.Data
			mapping.cacheRestApiId = convert.ToValue(m.RestApiId)
			mapping.cacheStage = convert.ToValue(m.Stage)
			res = append(res, mapping)
		}
	}
	return res, nil
}

// apigatewayBasePathMappingArgs maps one base path mapping of a domain name to
// the resource's fields. A base path is unique within its domain name.
func apigatewayBasePathMappingArgs(domainArn string, m types.BasePathMapping) map[string]*llx.RawData {
	basePath := convert.ToValue(m.BasePath)
	return map[string]*llx.RawData{
		"__id":     llx.StringData(domainArn + "/basepathmappings/" + basePath),
		"basePath": llx.StringData(basePath),
	}
}

func (a *mqlAwsApigatewayDomainNameBasePathMapping) restApi() (*mqlAwsApigatewayRestapi, error) {
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsApigateway, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	apis := obj.(*mqlAwsApigateway).GetRestApis()
	if apis.Error != nil {
		return nil, apis.Error
	}
	api := findApigatewayRestApi(apis.Data, a.cacheRegion, a.cacheRestApiId)
	if api == nil {
		a.RestApi.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return api, nil
}

func (a *mqlAwsApigatewayDomainNameBasePathMapping) stage() (*mqlAwsApigatewayStage, error) {
	if a.cacheStage == "" {
		a.Stage.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	api := a.GetRestApi()
	if api.Error != nil {
		return nil, api.Error
	}
	if api.Data == nil {
		a.Stage.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	stages := api.Data.GetStages()
	if stages.Error != nil {
		return nil, stages.Error
	}
	stage := findApigatewayStage(stages.Data, a.cacheStage)
	if stage == nil {
		a.Stage.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return stage, nil
}

// findApigatewayRestApi picks the REST API with the given id in the given
// region out of the scanned REST APIs. REST API ids are unique per region.
func findApigatewayRestApi(apis []any, region, id string) *mqlAwsApigatewayRestapi {
	if id == "" {
		return nil
	}
	for _, item := range apis {
		api, ok := item.(*mqlAwsApigatewayRestapi)
		if ok && api.Id.Data == id && api.Region.Data == region {
			return api
		}
	}
	return nil
}

// findApigatewayStage picks the stage with the given name out of the stages of
// one REST API.
func findApigatewayStage(stages []any, name string) *mqlAwsApigatewayStage {
	for _, item := range stages {
		stage, ok := item.(*mqlAwsApigatewayStage)
		if ok && stage.Name.Data == name {
			return stage
		}
	}
	return nil
}

// apigatewayAcmCertificate resolves a certificate ARN of a custom domain name
// to its ACM record, or to null when the domain name has none.
func apigatewayAcmCertificate(runtime *plugin.Runtime, certArn *string, field *plugin.TValue[*mqlAwsAcmCertificate]) (*mqlAwsAcmCertificate, error) {
	if certArn == nil || *certArn == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsAcmCertificate,
		map[string]*llx.RawData{"arn": llx.StringData(*certArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsAcmCertificate), nil
}
