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
