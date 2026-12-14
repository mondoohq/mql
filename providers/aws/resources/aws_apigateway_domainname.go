// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	"github.com/aws/aws-sdk-go-v2/service/apigateway/types"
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
				mqlDn, err := CreateResource(a.MqlRuntime, ResourceAwsApigatewayDomainName, apigatewayDomainNameArgs(region, dn))
				if err != nil {
					return nil, err
				}
				r := mqlDn.(*mqlAwsApigatewayDomainName)
				r.cacheCertificateArn = dn.CertificateArn
				r.cacheRegionalCertificateArn = dn.RegionalCertificateArn
				r.cacheOwnershipVerificationCertificateArn = dn.OwnershipVerificationCertificateArn
				res = append(res, r)
			}
		}
		return res, nil
	})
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
