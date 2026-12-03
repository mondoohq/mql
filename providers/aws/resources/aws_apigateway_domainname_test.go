// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/apigateway/types"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func TestApigatewayDomainNameArgs(t *testing.T) {
	t.Run("regional domain name", func(t *testing.T) {
		// Measured: us-east-1 regional custom domain with an imported ACM
		// certificate, `aws apigateway create-domain-name` response, 2026-12-03.
		uploaded := time.Date(2026, 12, 3, 14, 54, 8, 0, time.UTC)
		args := apigatewayDomainNameArgs("us-east-1", types.DomainName{
			DomainName:             aws.String("mqlv-tls.example.com"),
			DomainNameArn:          aws.String("arn:aws:apigateway:us-east-1::/domainnames/mqlv-tls.example.com"),
			CertificateUploadDate:  &uploaded,
			RegionalDomainName:     aws.String("d-bgrcgsa6la.execute-api.us-east-1.amazonaws.com"),
			RegionalCertificateArn: aws.String("arn:aws:acm:us-east-1:000000000000:certificate/107b4fb8-fe5e-450e-a4df-6da1750f30a4"),
			EndpointConfiguration: &types.EndpointConfiguration{
				Types:         []types.EndpointType{types.EndpointTypeRegional},
				IpAddressType: types.IpAddressTypeIpv4,
			},
			DomainNameStatus: types.DomainNameStatusAvailable,
			SecurityPolicy:   types.SecurityPolicyTls12,
			Tags:             map[string]string{"mqlv": "aws-tls-policies"},
			RoutingMode:      types.RoutingModeBasePathMappingOnly,
		})

		assert.Equal(t, "arn:aws:apigateway:us-east-1::/domainnames/mqlv-tls.example.com", args["__id"].Value)
		assert.Equal(t, "arn:aws:apigateway:us-east-1::/domainnames/mqlv-tls.example.com", args["arn"].Value)
		assert.Equal(t, "mqlv-tls.example.com", args["domainName"].Value)
		assert.Equal(t, "TLS_1_2", args["securityPolicy"].Value)
		assert.Equal(t, []any{"REGIONAL"}, args["endpointTypes"].Value)
		assert.Equal(t, "ipv4", args["ipAddressType"].Value)
		assert.Equal(t, "AVAILABLE", args["domainNameStatus"].Value)
		assert.Equal(t, "BASE_PATH_MAPPING_ONLY", args["routingMode"].Value)
		assert.Equal(t, "d-bgrcgsa6la.execute-api.us-east-1.amazonaws.com", args["regionalDomainName"].Value)
		assert.Equal(t, &uploaded, args["certificateUploadDate"].Value)
		assert.Equal(t, "", args["endpointAccessMode"].Value)
		assert.Equal(t, map[string]any{"mqlv": "aws-tls-policies"}, args["tags"].Value)
		// no mutual TLS: the truststore fields stay null, not empty
		assert.Equal(t, llx.NilData, args["mutualTlsTruststoreUri"])
		assert.Equal(t, llx.NilData, args["mutualTlsTruststoreVersion"])
		assert.Equal(t, llx.NilData, args["mutualTlsTruststoreWarnings"])
		assert.Equal(t, llx.NilData, args["certificateName"])
		assert.Equal(t, llx.NilData, args["distributionDomainName"])
	})

	t.Run("post-quantum policy with mutual TLS", func(t *testing.T) {
		// Synthetic: mutual TLS with truststore warnings and a private domain
		// name id; no target showed this, because mutual TLS needs a public
		// ACM certificate for a domain we control.
		args := apigatewayDomainNameArgs("eu-west-1", types.DomainName{
			DomainName:         aws.String("api.example.com"),
			DomainNameArn:      aws.String("arn:aws:apigateway:eu-west-1:000000000000:/domainnames/api.example.com+abc123"),
			DomainNameId:       aws.String("abc123"),
			SecurityPolicy:     types.SecurityPolicySecurityPolicyTls1312Pq202509,
			EndpointAccessMode: types.EndpointAccessModeStrict,
			MutualTlsAuthentication: &types.MutualTlsAuthentication{
				TruststoreUri:      aws.String("s3://bucket/truststore.pem"),
				TruststoreVersion:  aws.String("v2"),
				TruststoreWarnings: []string{"certificate 1 expired"},
			},
		})
		assert.Equal(t, "SecurityPolicy_TLS13_1_2_PQ_2025_09", args["securityPolicy"].Value)
		assert.Equal(t, "STRICT", args["endpointAccessMode"].Value)
		assert.Equal(t, "abc123", args["domainNameId"].Value)
		assert.Equal(t, "s3://bucket/truststore.pem", args["mutualTlsTruststoreUri"].Value)
		assert.Equal(t, "v2", args["mutualTlsTruststoreVersion"].Value)
		assert.Equal(t, []any{"certificate 1 expired"}, args["mutualTlsTruststoreWarnings"].Value)
		// no endpoint configuration: no types and a null IP address type
		assert.Equal(t, []any{}, args["endpointTypes"].Value)
		assert.Equal(t, llx.NilData, args["ipAddressType"])
	})

	t.Run("missing ARN falls back to the public domain name ARN", func(t *testing.T) {
		// Synthetic: a response without domainNameArn; no target showed this.
		args := apigatewayDomainNameArgs("us-east-2", types.DomainName{DomainName: aws.String("api.example.com")})
		assert.Equal(t, "arn:aws:apigateway:us-east-2::/domainnames/api.example.com", args["arn"].Value)
		assert.Equal(t, args["arn"].Value, args["__id"].Value)
	})
}
