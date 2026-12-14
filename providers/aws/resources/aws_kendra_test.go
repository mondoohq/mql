// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	kendradoc "github.com/aws/aws-sdk-go-v2/service/kendra/document"
	kendratypes "github.com/aws/aws-sdk-go-v2/service/kendra/types"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func TestDecodeKendraUserToken(t *testing.T) {
	// Synthetic: a JWT validated with a key held in Secrets Manager.
	jwt := decodeKendraUserToken(kendratypes.UserTokenConfiguration{JwtTokenTypeConfiguration: &kendratypes.JwtTokenTypeConfiguration{
		KeyLocation:            kendratypes.KeyLocationSecretManager,
		SecretManagerArn:       aws.String("arn:aws:secretsmanager:us-east-1:123456789012:secret:jwt-key"),
		Issuer:                 aws.String("https://idp.example.com"),
		ClaimRegex:             aws.String("^(.*)@example.com$"),
		UserNameAttributeField: aws.String("sub"),
		GroupAttributeField:    aws.String("groups"),
	}})
	assert.Equal(t, kendraUserToken{
		tokenType:              "JWT",
		keyLocation:            "SECRET_MANAGER",
		issuer:                 "https://idp.example.com",
		claimRegex:             "^(.*)@example.com$",
		secretArn:              "arn:aws:secretsmanager:us-east-1:123456789012:secret:jwt-key",
		userNameAttributeField: "sub",
		groupAttributeField:    "groups",
	}, jwt)

	// Synthetic: a JWT validated against a JWKS URL carries no secret.
	jwt = decodeKendraUserToken(kendratypes.UserTokenConfiguration{JwtTokenTypeConfiguration: &kendratypes.JwtTokenTypeConfiguration{
		KeyLocation: kendratypes.KeyLocationUrl,
		URL:         aws.String("https://idp.example.com/.well-known/jwks.json"),
	}})
	assert.Equal(t, "URL", jwt.keyLocation)
	assert.Equal(t, "https://idp.example.com/.well-known/jwks.json", jwt.url)
	assert.Equal(t, "", jwt.secretArn)

	// Synthetic: a JSON token has fields but no key.
	js := decodeKendraUserToken(kendratypes.UserTokenConfiguration{JsonTokenTypeConfiguration: &kendratypes.JsonTokenTypeConfiguration{
		UserNameAttributeField: aws.String("user"),
		GroupAttributeField:    aws.String("grp"),
	}})
	assert.Equal(t, kendraUserToken{tokenType: "JSON", userNameAttributeField: "user", groupAttributeField: "grp"}, js)

	// Synthetic: an empty configuration decodes to no token type.
	assert.Equal(t, kendraUserToken{}, decodeKendraUserToken(kendratypes.UserTokenConfiguration{}))
}

func TestDecodeKendraConnector(t *testing.T) {
	// Synthetic: absent configuration.
	assert.Equal(t, kendraConnector{}, decodeKendraConnector(nil, nil))

	// Synthetic: an S3 data source names its bucket and has no secret.
	c := decodeKendraConnector(nil, &kendratypes.DataSourceConfiguration{S3Configuration: &kendratypes.S3DataSourceConfiguration{BucketName: aws.String("docs")}})
	assert.Equal(t, "docs", c.bucket)
	assert.Equal(t, "", c.secretArn)

	// Synthetic: a legacy connector keeps its VPC placement inside its own configuration.
	c = decodeKendraConnector(nil, &kendratypes.DataSourceConfiguration{SharePointConfiguration: &kendratypes.SharePointConfiguration{
		SecretArn:        aws.String("arn:aws:secretsmanager:us-east-1:123456789012:secret:sp"),
		VpcConfiguration: &kendratypes.DataSourceVpcConfiguration{SubnetIds: []string{"subnet-1"}, SecurityGroupIds: []string{"sg-1"}},
	}})
	assert.Equal(t, "arn:aws:secretsmanager:us-east-1:123456789012:secret:sp", c.secretArn)
	assert.Equal(t, []string{"subnet-1"}, c.subnetIds)
	assert.Equal(t, []string{"sg-1"}, c.securityGroupIds)

	// Synthetic: the data source's own VPC configuration wins over the connector's.
	c = decodeKendraConnector(&kendratypes.DataSourceVpcConfiguration{SubnetIds: []string{"subnet-top"}}, &kendratypes.DataSourceConfiguration{
		ConfluenceConfiguration: &kendratypes.ConfluenceConfiguration{VpcConfiguration: &kendratypes.DataSourceVpcConfiguration{SubnetIds: []string{"subnet-inner"}}},
	})
	assert.Equal(t, []string{"subnet-top"}, c.subnetIds)

	// Synthetic: a database connector keeps its secret in the connection configuration.
	c = decodeKendraConnector(nil, &kendratypes.DataSourceConfiguration{DatabaseConfiguration: &kendratypes.DatabaseConfiguration{
		ConnectionConfiguration: &kendratypes.ConnectionConfiguration{SecretArn: aws.String("arn:aws:secretsmanager:us-east-1:123456789012:secret:db")},
	}})
	assert.Equal(t, "arn:aws:secretsmanager:us-east-1:123456789012:secret:db", c.secretArn)

	// Synthetic: connectors without a VPC option still report their secret.
	for name, cfg := range map[string]*kendratypes.DataSourceConfiguration{
		"googledrive": {GoogleDriveConfiguration: &kendratypes.GoogleDriveConfiguration{SecretArn: aws.String("s1")}},
		"onedrive":    {OneDriveConfiguration: &kendratypes.OneDriveConfiguration{SecretArn: aws.String("s1")}},
		"salesforce":  {SalesforceConfiguration: &kendratypes.SalesforceConfiguration{SecretArn: aws.String("s1")}},
		"servicenow":  {ServiceNowConfiguration: &kendratypes.ServiceNowConfiguration{SecretArn: aws.String("s1")}},
		"box":         {BoxConfiguration: &kendratypes.BoxConfiguration{SecretArn: aws.String("s1")}},
		"fsx":         {FsxConfiguration: &kendratypes.FsxConfiguration{SecretArn: aws.String("s1")}},
		"github":      {GitHubConfiguration: &kendratypes.GitHubConfiguration{SecretArn: aws.String("s1")}},
		"jira":        {JiraConfiguration: &kendratypes.JiraConfiguration{SecretArn: aws.String("s1")}},
		"quip":        {QuipConfiguration: &kendratypes.QuipConfiguration{SecretArn: aws.String("s1")}},
		"slack":       {SlackConfiguration: &kendratypes.SlackConfiguration{SecretArn: aws.String("s1")}},
	} {
		assert.Equal(t, "s1", decodeKendraConnector(nil, cfg).secretArn, name)
	}
}

func TestDecodeKendraTemplate(t *testing.T) {
	// Synthetic: an S3 template schema names its bucket and has no secret.
	sec, b := decodeKendraTemplate(map[string]any{
		"type": "S3",
		"connectionConfiguration": map[string]any{
			"repositoryEndpointMetadata": map[string]any{"BucketName": "docs"},
		},
	})
	assert.Equal(t, "", sec)
	assert.Equal(t, "docs", b)

	// Synthetic: a connector template keeps its secret at the top level; a
	// BucketName outside an S3 template is not a source bucket.
	sec, b = decodeKendraTemplate(map[string]any{
		"type":      "CONFLUENCE",
		"secretArn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:conf",
		"connectionConfiguration": map[string]any{
			"repositoryEndpointMetadata": map[string]any{"BucketName": "not-a-source"},
		},
	})
	assert.Equal(t, "arn:aws:secretsmanager:us-east-1:123456789012:secret:conf", sec)
	assert.Equal(t, "", b)

	// Synthetic: malformed shapes decode to nothing.
	sec, b = decodeKendraTemplate(map[string]any{"secretArn": 42, "connectionConfiguration": "x"})
	assert.Equal(t, "", sec)
	assert.Equal(t, "", b)

	// Synthetic: the template document is read through the SDK document type.
	c := decodeKendraConnector(nil, &kendratypes.DataSourceConfiguration{TemplateConfiguration: &kendratypes.TemplateConfiguration{
		Template: kendradoc.NewLazyDocument(map[string]any{"type": "GITHUB", "secretArn": "arn:aws:secretsmanager:us-east-1:123456789012:secret:gh"}),
	}})
	assert.Equal(t, "arn:aws:secretsmanager:us-east-1:123456789012:secret:gh", c.secretArn)
}

func TestDecodeKendraEnrichment(t *testing.T) {
	// Synthetic: no enrichment.
	assert.Equal(t, kendraEnrichment{}, decodeKendraEnrichment(nil))

	// Synthetic: only a post-extraction hook still names its bucket.
	e := decodeKendraEnrichment(&kendratypes.CustomDocumentEnrichmentConfiguration{
		RoleArn: aws.String("arn:aws:iam::123456789012:role/enrich"),
		PostExtractionHookConfiguration: &kendratypes.HookConfiguration{
			LambdaArn: aws.String("arn:aws:lambda:us-east-1:123456789012:function:post"),
			S3Bucket:  aws.String("enrich-bucket"),
		},
	})
	assert.Equal(t, kendraEnrichment{
		roleArn:       "arn:aws:iam::123456789012:role/enrich",
		postLambdaArn: "arn:aws:lambda:us-east-1:123456789012:function:post",
		bucket:        "enrich-bucket",
	}, e)

	// Synthetic: both hooks set.
	e = decodeKendraEnrichment(&kendratypes.CustomDocumentEnrichmentConfiguration{
		PreExtractionHookConfiguration:  &kendratypes.HookConfiguration{LambdaArn: aws.String("pre"), S3Bucket: aws.String("b1")},
		PostExtractionHookConfiguration: &kendratypes.HookConfiguration{LambdaArn: aws.String("post"), S3Bucket: aws.String("b1")},
	})
	assert.Equal(t, "pre", e.preLambdaArn)
	assert.Equal(t, "post", e.postLambdaArn)
	assert.Equal(t, "b1", e.bucket)
}

func TestDecodeKendraSyncMetrics(t *testing.T) {
	// Synthetic: counts arrive as decimal strings; absent or malformed counts are null.
	m := decodeKendraSyncMetrics(&kendratypes.DataSourceSyncJobMetrics{
		DocumentsAdded:    aws.String("12"),
		DocumentsModified: aws.String("0"),
		DocumentsFailed:   aws.String("n/a"),
	})
	assert.Equal(t, llx.IntData(12), m.added)
	assert.Equal(t, llx.IntData(0), m.modified)
	assert.Equal(t, llx.NilData, m.deleted)
	assert.Equal(t, llx.NilData, m.failed)
	assert.Equal(t, llx.NilData, m.scanned)

	m = decodeKendraSyncMetrics(nil)
	assert.Equal(t, llx.NilData, m.added)
}

func TestKendraKmsKeyArn(t *testing.T) {
	// Synthetic: the API echoes either a key ID or a key ARN.
	assert.Equal(t, "", kendraKmsKeyArn("", "us-east-1", "123456789012"))
	assert.Equal(t, "arn:aws:kms:us-east-1:123456789012:key/abcd", kendraKmsKeyArn("abcd", "us-east-1", "123456789012"))
	assert.Equal(t, "arn:aws:kms:eu-west-1:999999999999:key/abcd", kendraKmsKeyArn("arn:aws:kms:eu-west-1:999999999999:key/abcd", "us-east-1", "123456789012"))
}

func TestIsKendraNotAuthorized(t *testing.T) {
	// Measured: ListIndices in regions where the account may not use Kendra,
	// aws provider live run 2026-12-08.
	assert.True(t, isKendraNotAuthorized(fmt.Errorf("operation error kendra: ListIndices: %w",
		&smithy.GenericAPIError{Code: "NotAuthorizedException", Message: "Your account is not authorized to make this call."})))
	// Synthetic: other API errors and transport errors are not this answer.
	assert.False(t, isKendraNotAuthorized(&smithy.GenericAPIError{Code: "AccessDeniedException"}))
	assert.False(t, isKendraNotAuthorized(errors.New("connection refused")))
	assert.False(t, isKendraNotAuthorized(nil))
}

func TestKendraSmallHelpers(t *testing.T) {
	// Synthetic: S3 paths, millisecond timestamps, endpoints, pagination guard, and ID picking.
	b, k := kendraS3Path(nil)
	assert.Equal(t, "", b)
	assert.Equal(t, "", k)
	b, k = kendraS3Path(&kendratypes.S3Path{Bucket: aws.String("faqs"), Key: aws.String("a.csv")})
	assert.Equal(t, "faqs", b)
	assert.Equal(t, "a.csv", k)

	assert.Nil(t, kendraMillisToTime(nil))
	ts := kendraMillisToTime(aws.Int64(1700000000123))
	assert.Equal(t, time.Date(2023, 11, 14, 22, 13, 20, 123000000, time.UTC), *ts)

	assert.Equal(t, []any{"https://a.example"}, kendraExperienceEndpoints([]kendratypes.ExperienceEndpoint{{Endpoint: aws.String("https://a.example")}, {}}))

	assert.False(t, kendraHasNextPage(nil, nil))
	assert.False(t, kendraHasNextPage(nil, aws.String("")))
	assert.True(t, kendraHasNextPage(nil, aws.String("t1")))
	assert.False(t, kendraHasNextPage(aws.String("t1"), aws.String("t1")))
	assert.True(t, kendraHasNextPage(aws.String("t1"), aws.String("t2")))

	list := []any{"a", "b", "c"}
	assert.Equal(t, []any{"a", "c"}, kendraPickById(list, []string{"c", "a", "z"}, func(r any) string { return r.(string) }))
	assert.Empty(t, kendraPickById(list, nil, func(r any) string { return r.(string) }))
}
