// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/iot"
	iottypes "github.com/aws/aws-sdk-go-v2/service/iot/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
)

func (a *mqlAwsIot) id() (string, error) {
	return "aws.iot", nil
}

func (a *mqlAwsIot) domainConfigurations() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "iot", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Iot(region)
		names := []string{}
		paginator := iot.NewListDomainConfigurationsPaginator(svc, &iot.ListDomainConfigurationsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, summary := range page.DomainConfigurations {
				if summary.DomainConfigurationName != nil {
					names = append(names, *summary.DomainConfigurationName)
				}
			}
		}

		res := []any{}
		for _, name := range names {
			out, err := svc.DescribeDomainConfiguration(ctx, &iot.DescribeDomainConfigurationInput{
				DomainConfigurationName: &name,
			})
			if err != nil {
				return nil, err
			}
			args, certArns := iotDomainConfigurationArgs(region, out)
			mqlCfg, err := CreateResource(a.MqlRuntime, ResourceAwsIotDomainConfiguration, args)
			if err != nil {
				return nil, err
			}
			mqlCfg.(*mqlAwsIotDomainConfiguration).cacheServerCertificateArns = certArns
			res = append(res, mqlCfg)
		}
		return res, nil
	})
}

// iotDomainConfigurationArgs maps a DescribeDomainConfiguration response to
// the resource's fields, and returns the ARNs of the server certificates the
// endpoint presents. Values the response leaves out stay null.
func iotDomainConfigurationArgs(region string, out *iot.DescribeDomainConfigurationOutput) (map[string]*llx.RawData, []string) {
	cfgArn := convert.ToValue(out.DomainConfigurationArn)

	tlsPolicy := llx.NilData
	if out.TlsConfig != nil {
		tlsPolicy = llx.StringDataPtr(out.TlsConfig.SecurityPolicy)
	}
	ocspCheck := llx.NilData
	if out.ServerCertificateConfig != nil {
		ocspCheck = llx.BoolDataPtr(out.ServerCertificateConfig.EnableOCSPCheck)
	}

	args := map[string]*llx.RawData{
		"__id":                llx.StringData(cfgArn),
		"arn":                 llx.StringData(cfgArn),
		"name":                llx.StringDataPtr(out.DomainConfigurationName),
		"region":              llx.StringData(region),
		"domainName":          llx.StringDataPtr(out.DomainName),
		"domainType":          llx.StringDataPtr(nonEmptyEnum(out.DomainType)),
		"serviceType":         llx.StringDataPtr(nonEmptyEnum(out.ServiceType)),
		"status":              llx.StringDataPtr(nonEmptyEnum(out.DomainConfigurationStatus)),
		"lastStatusChangedAt": llx.TimeDataPtr(out.LastStatusChangeDate),
		"tlsSecurityPolicy":   tlsPolicy,
		"applicationProtocol": llx.StringDataPtr(nonEmptyEnum(out.ApplicationProtocol)),
		"authenticationType":  llx.StringDataPtr(nonEmptyEnum(out.AuthenticationType)),
		"ocspCheckEnabled":    ocspCheck,
	}
	return args, iotServerCertificateArns(out.ServerCertificates)
}

// iotServerCertificateArns returns the ARNs of the server certificates,
// skipping entries that carry none.
func iotServerCertificateArns(certs []iottypes.ServerCertificateSummary) []string {
	res := make([]string, 0, len(certs))
	for _, c := range certs {
		if c.ServerCertificateArn == nil || *c.ServerCertificateArn == "" {
			continue
		}
		res = append(res, *c.ServerCertificateArn)
	}
	return res
}

type mqlAwsIotDomainConfigurationInternal struct {
	cacheServerCertificateArns []string
}

func (a *mqlAwsIotDomainConfiguration) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsIotDomainConfiguration) serverCertificates() ([]any, error) {
	res := make([]any, 0, len(a.cacheServerCertificateArns))
	for _, certArn := range a.cacheServerCertificateArns {
		mqlCert, err := NewResource(a.MqlRuntime, ResourceAwsAcmCertificate,
			map[string]*llx.RawData{"arn": llx.StringData(certArn)})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlCert)
	}
	return res, nil
}
