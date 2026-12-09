// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iot"
	iottypes "github.com/aws/aws-sdk-go-v2/service/iot/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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

func (a *mqlAwsIot) certificates() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "iot", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Iot(region)
		res := []any{}
		paginator := iot.NewListCertificatesPaginator(svc, &iot.ListCertificatesInput{PageSize: aws.Int32(250)})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, c := range page.Certificates {
				mqlCert, err := CreateResource(a.MqlRuntime, ResourceAwsIotCertificate, iotCertificateArgs(region, c))
				if err != nil {
					return nil, err
				}
				res = append(res, mqlCert)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsIot) caCertificates() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "iot", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Iot(region)
		res := []any{}
		paginator := iot.NewListCACertificatesPaginator(svc, &iot.ListCACertificatesInput{PageSize: aws.Int32(250)})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, c := range page.Certificates {
				mqlCert, err := CreateResource(a.MqlRuntime, ResourceAwsIotCaCertificate, iotCaCertificateArgs(region, c))
				if err != nil {
					return nil, err
				}
				res = append(res, mqlCert)
			}
		}
		return res, nil
	})
}

// iotCertificateArgs maps a ListCertificates entry to the resource's fields.
func iotCertificateArgs(region string, c iottypes.Certificate) map[string]*llx.RawData {
	certArn := convert.ToValue(c.CertificateArn)
	return map[string]*llx.RawData{
		"__id":      llx.StringData(certArn),
		"arn":       llx.StringData(certArn),
		"id":        llx.StringDataPtr(c.CertificateId),
		"region":    llx.StringData(region),
		"status":    llx.StringDataPtr(nonEmptyEnum(c.Status)),
		"createdAt": llx.TimeDataPtr(c.CreationDate),
	}
}

// iotCaCertificateArgs maps a ListCACertificates entry to the resource's fields.
func iotCaCertificateArgs(region string, c iottypes.CACertificate) map[string]*llx.RawData {
	certArn := convert.ToValue(c.CertificateArn)
	return map[string]*llx.RawData{
		"__id":      llx.StringData(certArn),
		"arn":       llx.StringData(certArn),
		"id":        llx.StringDataPtr(c.CertificateId),
		"region":    llx.StringData(region),
		"status":    llx.StringDataPtr(nonEmptyEnum(c.Status)),
		"createdAt": llx.TimeDataPtr(c.CreationDate),
	}
}

type mqlAwsIotCertificateInternal struct {
	lock        sync.Mutex
	fetched     bool
	description *iottypes.CertificateDescription
	fetchErr    error
}

func (a *mqlAwsIotCertificate) id() (string, error) {
	return a.Arn.Data, nil
}

// describe reads the certificate's details once for the fields the list
// call does not return.
func (a *mqlAwsIotCertificate) describe() (*iottypes.CertificateDescription, error) {
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched {
		return a.description, a.fetchErr
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	certID := a.Id.Data
	out, err := conn.Iot(a.Region.Data).DescribeCertificate(context.Background(), &iot.DescribeCertificateInput{CertificateId: &certID})
	a.fetched = true
	if err != nil {
		if Is400AccessDeniedError(err) {
			err = llx.Forbidden(err, llx.WithPermissions("iot:DescribeCertificate"))
		}
		a.fetchErr = err
		return nil, err
	}
	if out.CertificateDescription == nil {
		a.description = &iottypes.CertificateDescription{}
	} else {
		a.description = out.CertificateDescription
	}
	return a.description, nil
}

func (a *mqlAwsIotCertificate) lastModifiedAt() (*time.Time, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	if d.LastModifiedDate == nil {
		a.LastModifiedAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return d.LastModifiedDate, nil
}

// certificateMode comes from DescribeCertificate: ListCertificates leaves it
// out of its entries.
func (a *mqlAwsIotCertificate) certificateMode() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	if d.CertificateMode == "" {
		a.CertificateMode.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return string(d.CertificateMode), nil
}

func (a *mqlAwsIotCertificate) certificate() (plugin.Resource, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	res, err := encodedCertificate(a.MqlRuntime, convert.ToValue(d.CertificatePem))
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}

func (a *mqlAwsIotCertificate) caCertificate() (*mqlAwsIotCaCertificate, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	caID := convert.ToValue(d.CaCertificateId)
	if caID == "" {
		a.CaCertificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	obj, err := CreateResource(a.MqlRuntime, ResourceAwsIot, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	cas := obj.(*mqlAwsIot).GetCaCertificates()
	if cas.Error != nil {
		return nil, cas.Error
	}
	for _, raw := range cas.Data {
		if ca, ok := raw.(*mqlAwsIotCaCertificate); ok && ca.Id.Data == caID && ca.Region.Data == a.Region.Data {
			return ca, nil
		}
	}
	a.CaCertificate.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

type mqlAwsIotCaCertificateInternal struct {
	lock        sync.Mutex
	fetched     bool
	description *iottypes.CACertificateDescription
	fetchErr    error
}

func (a *mqlAwsIotCaCertificate) id() (string, error) {
	return a.Arn.Data, nil
}

// describe reads the CA certificate's details once for the fields the list
// call does not return.
func (a *mqlAwsIotCaCertificate) describe() (*iottypes.CACertificateDescription, error) {
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched {
		return a.description, a.fetchErr
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	certID := a.Id.Data
	out, err := conn.Iot(a.Region.Data).DescribeCACertificate(context.Background(), &iot.DescribeCACertificateInput{CertificateId: &certID})
	a.fetched = true
	if err != nil {
		if Is400AccessDeniedError(err) {
			err = llx.Forbidden(err, llx.WithPermissions("iot:DescribeCACertificate"))
		}
		a.fetchErr = err
		return nil, err
	}
	if out.CertificateDescription == nil {
		a.description = &iottypes.CACertificateDescription{}
	} else {
		a.description = out.CertificateDescription
	}
	return a.description, nil
}

func (a *mqlAwsIotCaCertificate) lastModifiedAt() (*time.Time, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	if d.LastModifiedDate == nil {
		a.LastModifiedAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return d.LastModifiedDate, nil
}

func (a *mqlAwsIotCaCertificate) certificateMode() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	if d.CertificateMode == "" {
		a.CertificateMode.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return string(d.CertificateMode), nil
}

func (a *mqlAwsIotCaCertificate) autoRegistrationStatus() (string, error) {
	d, err := a.describe()
	if err != nil {
		return "", err
	}
	if d.AutoRegistrationStatus == "" {
		a.AutoRegistrationStatus.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return string(d.AutoRegistrationStatus), nil
}

func (a *mqlAwsIotCaCertificate) certificate() (plugin.Resource, error) {
	d, err := a.describe()
	if err != nil {
		return nil, err
	}
	res, err := encodedCertificate(a.MqlRuntime, convert.ToValue(d.CertificatePem))
	if err != nil {
		return nil, err
	}
	if res == nil {
		a.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return res, nil
}
