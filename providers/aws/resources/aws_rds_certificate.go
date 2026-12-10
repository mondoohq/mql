// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/service/rds"
	rds_types "github.com/aws/aws-sdk-go-v2/service/rds/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
)

func (a *mqlAwsRds) certificates() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)

	return perRegion(conn, "rds", func(ctx context.Context, region string) ([]any, error) {
		res := []any{}
		svc := conn.Rds(region)
		paginator := rds.NewDescribeCertificatesPaginator(svc, &rds.DescribeCertificatesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			defaultID := ""
			if page.DefaultCertificateForNewLaunches != nil {
				defaultID = *page.DefaultCertificateForNewLaunches
			}
			for _, cert := range page.Certificates {
				mqlCert, err := CreateResource(a.MqlRuntime, "aws.rds.certificate",
					rdsCertificateArgs(region, cert, defaultID))
				if err != nil {
					return nil, err
				}
				res = append(res, mqlCert)
			}
		}
		return res, nil
	})
}

// rdsCertificateArgs returns the fields of one aws.rds.certificate.
// defaultID is the region's DefaultCertificateForNewLaunches.
func rdsCertificateArgs(region string, cert rds_types.Certificate, defaultID string) map[string]*llx.RawData {
	identifier := ""
	if cert.CertificateIdentifier != nil {
		identifier = *cert.CertificateIdentifier
	}
	id := region + "/" + identifier
	if cert.CertificateArn != nil && *cert.CertificateArn != "" {
		id = *cert.CertificateArn
	}
	return map[string]*llx.RawData{
		"__id":                      llx.StringData(id),
		"arn":                       llx.StringDataPtr(cert.CertificateArn),
		"identifier":                llx.StringData(identifier),
		"region":                    llx.StringData(region),
		"certificateType":           llx.StringDataPtr(cert.CertificateType),
		"thumbprint":                llx.StringDataPtr(cert.Thumbprint),
		"validFrom":                 llx.TimeDataPtr(cert.ValidFrom),
		"validTill":                 llx.TimeDataPtr(cert.ValidTill),
		"defaultForNewLaunches":     llx.BoolData(identifier != "" && identifier == defaultID),
		"customerOverride":          llx.BoolDataPtr(cert.CustomerOverride),
		"customerOverrideValidTill": llx.TimeDataPtr(cert.CustomerOverrideValidTill),
	}
}

// rdsCertificateFor resolves a CA identifier in a region against the
// account's certificate list. It returns nil when the identifier is empty or
// the region offers no such certificate.
func rdsCertificateFor(runtime *plugin.Runtime, region, identifier string) (*mqlAwsRdsCertificate, error) {
	if identifier == "" {
		return nil, nil
	}
	parent, err := rdsGetParent(runtime)
	if err != nil {
		return nil, err
	}
	certs := parent.GetCertificates()
	if certs.Error != nil {
		return nil, certs.Error
	}
	for _, raw := range certs.Data {
		cert, ok := raw.(*mqlAwsRdsCertificate)
		if !ok {
			continue
		}
		if cert.Region.Data == region && cert.Identifier.Data == identifier {
			return cert, nil
		}
	}
	return nil, nil
}

func (a *mqlAwsRdsDbinstance) caCertificate() (*mqlAwsRdsCertificate, error) {
	cert, err := rdsCertificateFor(a.MqlRuntime, a.Region.Data, a.CertificateAuthority.Data)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		a.CaCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}

func (a *mqlAwsRdsDbcluster) caCertificate() (*mqlAwsRdsCertificate, error) {
	cert, err := rdsCertificateFor(a.MqlRuntime, a.Region.Data, a.CertificateAuthority.Data)
	if err != nil {
		return nil, err
	}
	if cert == nil {
		a.CaCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return cert, nil
}
