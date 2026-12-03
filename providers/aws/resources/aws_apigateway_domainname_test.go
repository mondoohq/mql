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
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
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

func TestApigatewayBasePathMappingArgs(t *testing.T) {
	domainArn := "arn:aws:apigateway:us-east-1::/domainnames/mqlv-bpm.example.com"

	// Measured: us-east-1 regional custom domain, `aws apigateway
	// get-base-path-mappings` response, 2026-12-03. API Gateway reports the
	// root of the domain as the literal base path "(none)".
	root := apigatewayBasePathMappingArgs(domainArn, types.BasePathMapping{
		BasePath:  aws.String("(none)"),
		RestApiId: aws.String("9j1fyn0j74"),
		Stage:     aws.String("prod"),
	})
	assert.Equal(t, "(none)", root["basePath"].Value)
	assert.Equal(t, domainArn+"/basepathmappings/(none)", root["__id"].Value)

	// Measured: same domain, the "v1" mapping created without a stage.
	v1 := apigatewayBasePathMappingArgs(domainArn, types.BasePathMapping{
		BasePath:  aws.String("v1"),
		RestApiId: aws.String("9j1fyn0j74"),
	})
	assert.Equal(t, "v1", v1["basePath"].Value)
	// Two mappings of one domain must not share a cache entry.
	assert.NotEqual(t, root["__id"].Value, v1["__id"].Value)

	// Synthetic: the same base path on another domain name; no target showed this.
	other := apigatewayBasePathMappingArgs("arn:aws:apigateway:us-east-1::/domainnames/other.example.com",
		types.BasePathMapping{BasePath: aws.String("v1")})
	assert.NotEqual(t, v1["__id"].Value, other["__id"].Value)
}

func TestFindApigatewayRestApi(t *testing.T) {
	api := func(region, id string) *mqlAwsApigatewayRestapi {
		return &mqlAwsApigatewayRestapi{
			Region: plugin.TValue[string]{Data: region, State: plugin.StateIsSet},
			Id:     plugin.TValue[string]{Data: id, State: plugin.StateIsSet},
		}
	}
	// Measured: the REST API the us-east-1 mappings named, 2026-12-03.
	east := api("us-east-1", "9j1fyn0j74")
	// Synthetic: REST API ids are unique per region only; no target showed a
	// collision.
	west := api("us-west-2", "9j1fyn0j74")
	apis := []any{west, east}

	assert.Same(t, east, findApigatewayRestApi(apis, "us-east-1", "9j1fyn0j74"))
	assert.Same(t, west, findApigatewayRestApi(apis, "us-west-2", "9j1fyn0j74"))
	// Measured: with a tag filter that left the API out of the scan, the
	// mapping's restApi read null, 2026-12-03.
	assert.Nil(t, findApigatewayRestApi(apis, "us-east-1", "missing"))
	// Synthetic: a mapping without an API id; no target showed this.
	assert.Nil(t, findApigatewayRestApi(apis, "us-east-1", ""))
}

func TestFindApigatewayStage(t *testing.T) {
	stage := func(name string) *mqlAwsApigatewayStage {
		return &mqlAwsApigatewayStage{Name: plugin.TValue[string]{Data: name, State: plugin.StateIsSet}}
	}
	prod := stage("prod")
	stages := []any{stage("dev"), prod}

	assert.Same(t, prod, findApigatewayStage(stages, "prod"))
	// Synthetic: a mapping naming a stage that was deleted; no target showed this.
	assert.Nil(t, findApigatewayStage(stages, "staging"))
}
