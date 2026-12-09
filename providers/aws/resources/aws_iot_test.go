// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iot"
	iottypes "github.com/aws/aws-sdk-go-v2/service/iot/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIotDomainConfigurationArgs(t *testing.T) {
	t.Run("default data endpoint with a TLS policy", func(t *testing.T) {
		// Measured: aws iot describe-domain-configuration --domain-configuration-name
		// iot:Data-ATS, us-east-1, 2026-12-09. Account id and endpoint prefix replaced.
		changed := time.Date(2025, 7, 1, 23, 3, 24, 394000000, time.UTC)
		out := &iot.DescribeDomainConfigurationOutput{
			DomainConfigurationName:   aws.String("iot:Data-ATS"),
			DomainConfigurationArn:    aws.String("arn:aws:iot:us-east-1:123456789012:domainconfiguration/iot:Data-ATS"),
			DomainName:                aws.String("example-ats.iot.us-east-1.amazonaws.com"),
			ServerCertificates:        []iottypes.ServerCertificateSummary{},
			DomainConfigurationStatus: iottypes.DomainConfigurationStatusEnabled,
			ServiceType:               iottypes.ServiceTypeData,
			DomainType:                iottypes.DomainTypeEndpoint,
			LastStatusChangeDate:      &changed,
			TlsConfig:                 &iottypes.TlsConfig{SecurityPolicy: aws.String("IoTSecurityPolicy_TLS13_1_2_2022_10")},
			AuthenticationType:        iottypes.AuthenticationTypeDefault,
			ApplicationProtocol:       iottypes.ApplicationProtocolDefault,
		}
		args, certs := iotDomainConfigurationArgs("us-east-1", out)

		assert.Equal(t, "arn:aws:iot:us-east-1:123456789012:domainconfiguration/iot:Data-ATS", args["__id"].Value)
		assert.Equal(t, "iot:Data-ATS", args["name"].Value)
		assert.Equal(t, "us-east-1", args["region"].Value)
		assert.Equal(t, "example-ats.iot.us-east-1.amazonaws.com", args["domainName"].Value)
		assert.Equal(t, "ENDPOINT", args["domainType"].Value)
		assert.Equal(t, "DATA", args["serviceType"].Value)
		assert.Equal(t, "ENABLED", args["status"].Value)
		assert.Equal(t, &changed, args["lastStatusChangedAt"].Value)
		assert.Equal(t, "IoTSecurityPolicy_TLS13_1_2_2022_10", args["tlsSecurityPolicy"].Value)
		assert.Equal(t, "DEFAULT", args["authenticationType"].Value)
		assert.Equal(t, "DEFAULT", args["applicationProtocol"].Value)
		assert.Nil(t, args["ocspCheckEnabled"].Value)
		assert.Empty(t, certs)
	})

	t.Run("default jobs endpoint without TLS configuration", func(t *testing.T) {
		// Measured: aws iot describe-domain-configuration --domain-configuration-name
		// iot:Jobs, us-east-1, 2026-12-09. The response carries no tlsConfig,
		// authenticationType or applicationProtocol.
		out := &iot.DescribeDomainConfigurationOutput{
			DomainConfigurationName:   aws.String("iot:Jobs"),
			DomainConfigurationArn:    aws.String("arn:aws:iot:us-east-1:123456789012:domainconfiguration/iot:Jobs"),
			DomainName:                aws.String("example.jobs.iot.us-east-1.amazonaws.com"),
			DomainConfigurationStatus: iottypes.DomainConfigurationStatusEnabled,
			ServiceType:               iottypes.ServiceTypeJobs,
			DomainType:                iottypes.DomainTypeEndpoint,
		}
		args, _ := iotDomainConfigurationArgs("us-east-1", out)

		assert.Equal(t, "JOBS", args["serviceType"].Value)
		assert.Nil(t, args["tlsSecurityPolicy"].Value)
		assert.Nil(t, args["authenticationType"].Value)
		assert.Nil(t, args["applicationProtocol"].Value)
		assert.Nil(t, args["ocspCheckEnabled"].Value)
		assert.Nil(t, args["lastStatusChangedAt"].Value)
	})

	t.Run("custom domain with server certificates and OCSP", func(t *testing.T) {
		// Synthetic: a customer managed domain presenting ACM certificates, one
		// summary without an ARN; no target showed this.
		out := &iot.DescribeDomainConfigurationOutput{
			DomainConfigurationName: aws.String("custom"),
			DomainConfigurationArn:  aws.String("arn:aws:iot:eu-west-1:123456789012:domainconfiguration/custom/abcde"),
			DomainType:              iottypes.DomainTypeCustomerManaged,
			TlsConfig:               &iottypes.TlsConfig{},
			ServerCertificateConfig: &iottypes.ServerCertificateConfig{EnableOCSPCheck: aws.Bool(false)},
			ServerCertificates: []iottypes.ServerCertificateSummary{
				{ServerCertificateArn: aws.String("arn:aws:acm:eu-west-1:123456789012:certificate/one"), ServerCertificateStatus: iottypes.ServerCertificateStatusValid},
				{ServerCertificateStatus: iottypes.ServerCertificateStatusInvalid},
				{ServerCertificateArn: aws.String("arn:aws:acm:eu-west-1:123456789012:certificate/two")},
			},
		}
		args, certs := iotDomainConfigurationArgs("eu-west-1", out)

		assert.Equal(t, "CUSTOMER_MANAGED", args["domainType"].Value)
		// A TLS configuration without a policy name reads null, not "".
		assert.Nil(t, args["tlsSecurityPolicy"].Value)
		assert.Equal(t, false, args["ocspCheckEnabled"].Value)
		require.Len(t, certs, 2)
		assert.Equal(t, []string{
			"arn:aws:acm:eu-west-1:123456789012:certificate/one",
			"arn:aws:acm:eu-west-1:123456789012:certificate/two",
		}, certs)
	})
}

func TestIotCertificateArgs(t *testing.T) {
	// Measured: aws iot list-certificates, us-east-1, 2026-12-09, for a
	// certificate registered with a CA. The entry carries no certificateMode
	// although DescribeCertificate reports SNI_ONLY. Account id replaced.
	created := time.Date(2026, 12, 9, 22, 3, 16, 642000000, time.UTC)
	args := iotCertificateArgs("us-east-1", iottypes.Certificate{
		CertificateArn: aws.String("arn:aws:iot:us-east-1:123456789012:cert/cebd94c39ff64e2b7c42859c4e548f54e58b4148a62b87352b4ce29c7d9c30f2"),
		CertificateId:  aws.String("cebd94c39ff64e2b7c42859c4e548f54e58b4148a62b87352b4ce29c7d9c30f2"),
		Status:         iottypes.CertificateStatusInactive,
		CreationDate:   &created,
	})
	assert.Equal(t, "arn:aws:iot:us-east-1:123456789012:cert/cebd94c39ff64e2b7c42859c4e548f54e58b4148a62b87352b4ce29c7d9c30f2", args["__id"].Value)
	assert.Equal(t, "cebd94c39ff64e2b7c42859c4e548f54e58b4148a62b87352b4ce29c7d9c30f2", args["id"].Value)
	assert.Equal(t, "us-east-1", args["region"].Value)
	assert.Equal(t, "INACTIVE", args["status"].Value)
	assert.Equal(t, &created, args["createdAt"].Value)

	// Synthetic: an entry without a status or creation date; no list showed this.
	empty := iotCertificateArgs("eu-west-1", iottypes.Certificate{CertificateArn: aws.String("arn:aws:iot:eu-west-1:123456789012:cert/x")})
	assert.Nil(t, empty["status"].Value)
	assert.Nil(t, empty["createdAt"].Value)
}

func TestIotCaCertificateArgs(t *testing.T) {
	// Measured: aws iot list-ca-certificates, us-east-1, 2026-12-09, for a CA
	// registered in SNI_ONLY mode. Account id replaced.
	created := time.Date(2026, 12, 9, 22, 3, 15, 383000000, time.UTC)
	args := iotCaCertificateArgs("us-east-1", iottypes.CACertificate{
		CertificateArn: aws.String("arn:aws:iot:us-east-1:123456789012:cacert/71581ac72e739cdc04cba321ef54cdd503f1744cc3b50f0d23b180c8fc7be50e"),
		CertificateId:  aws.String("71581ac72e739cdc04cba321ef54cdd503f1744cc3b50f0d23b180c8fc7be50e"),
		Status:         iottypes.CACertificateStatusActive,
		CreationDate:   &created,
	})
	assert.Equal(t, "arn:aws:iot:us-east-1:123456789012:cacert/71581ac72e739cdc04cba321ef54cdd503f1744cc3b50f0d23b180c8fc7be50e", args["__id"].Value)
	assert.Equal(t, "71581ac72e739cdc04cba321ef54cdd503f1744cc3b50f0d23b180c8fc7be50e", args["id"].Value)
	assert.Equal(t, "ACTIVE", args["status"].Value)
	assert.Equal(t, &created, args["createdAt"].Value)
}
