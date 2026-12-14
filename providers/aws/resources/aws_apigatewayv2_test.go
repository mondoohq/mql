// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	apigwv2types "github.com/aws/aws-sdk-go-v2/service/apigatewayv2/types"
	"github.com/stretchr/testify/assert"
)

func TestApigatewayv2DomainNameConfigurationArgs(t *testing.T) {
	domainArn := "arn:aws:apigateway:us-east-1::/domainnames/mqlv-v2tls.example.com"

	t.Run("regional configuration", func(t *testing.T) {
		// Measured: us-east-1 regional custom domain with an imported ACM
		// certificate, `aws apigatewayv2 create-domain-name` response, 2026-12-09.
		args := apigatewayv2DomainNameConfigurationArgs(domainArn, 0, apigwv2types.DomainNameConfiguration{
			ApiGatewayDomainName: aws.String("d-aqp5jvt9kg.execute-api.us-east-1.amazonaws.com"),
			CertificateArn:       aws.String("arn:aws:acm:us-east-1:123456789012:certificate/6935cf41-87de-44e0-86e0-f125d57755ca"),
			DomainNameStatus:     apigwv2types.DomainNameStatusAvailable,
			EndpointType:         apigwv2types.EndpointTypeRegional,
			HostedZoneId:         aws.String("Z1UJRXOUMOOFQ8"),
			IpAddressType:        apigwv2types.IpAddressTypeIpv4,
			SecurityPolicy:       apigwv2types.SecurityPolicyTls12,
		})

		assert.Equal(t, domainArn+"/configurations/0", args["__id"].Value)
		assert.Equal(t, "REGIONAL", args["endpointType"].Value)
		assert.Equal(t, "TLS_1_2", args["securityPolicy"].Value)
		assert.Equal(t, "d-aqp5jvt9kg.execute-api.us-east-1.amazonaws.com", args["apiGatewayDomainName"].Value)
		assert.Equal(t, "Z1UJRXOUMOOFQ8", args["hostedZoneId"].Value)
		assert.Equal(t, "ipv4", args["ipAddressType"].Value)
		assert.Equal(t, "AVAILABLE", args["domainNameStatus"].Value)
		// The response carried no certificate name, upload date or status
		// message: they read null, not an empty string or year 1.
		assert.Nil(t, args["certificateName"].Value)
		assert.Nil(t, args["certificateUploadDate"].Value)
		assert.Nil(t, args["domainNameStatusMessage"].Value)
	})

	t.Run("optional values present", func(t *testing.T) {
		// Synthetic: certificate name, upload date and status message set; no
		// target showed these on an API Gateway v2 domain name.
		uploaded := time.Date(2024, 5, 1, 10, 0, 0, 0, time.UTC)
		args := apigatewayv2DomainNameConfigurationArgs(domainArn, 0, apigwv2types.DomainNameConfiguration{
			CertificateName:         aws.String("edge-cert"),
			CertificateUploadDate:   &uploaded,
			DomainNameStatusMessage: aws.String("Update is in progress."),
			SecurityPolicy:          apigwv2types.SecurityPolicyTls10,
		})
		assert.Equal(t, "edge-cert", args["certificateName"].Value)
		assert.Equal(t, &uploaded, args["certificateUploadDate"].Value)
		assert.Equal(t, "Update is in progress.", args["domainNameStatusMessage"].Value)
		assert.Equal(t, "TLS_1_0", args["securityPolicy"].Value)
	})

	t.Run("configurations of one domain have distinct ids", func(t *testing.T) {
		// Synthetic: two configurations on one domain name; no target showed this.
		a := apigatewayv2DomainNameConfigurationArgs(domainArn, 0, apigwv2types.DomainNameConfiguration{EndpointType: apigwv2types.EndpointTypeRegional})
		b := apigatewayv2DomainNameConfigurationArgs(domainArn, 1, apigwv2types.DomainNameConfiguration{EndpointType: apigwv2types.EndpointTypeRegional})
		assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
	})
}
