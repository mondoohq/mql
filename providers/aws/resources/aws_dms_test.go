// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	dmstypes "github.com/aws/aws-sdk-go-v2/service/databasemigrationservice/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func TestDmsEndpointSecuritySettings(t *testing.T) {
	for _, tc := range []struct {
		name     string
		endpoint dmstypes.Endpoint
		mongo    any
		neptune  any
		redis    any
	}{
		// Measured: MongoDB, Neptune and Redis endpoints before and after the setting was changed, eu-west-3, 2026-12-29.
		{"mongodb", dmstypes.Endpoint{MongoDbSettings: &dmstypes.MongoDbSettings{AuthType: dmstypes.AuthTypeValueNo}}, "no", nil, nil},
		{"mongodb with password", dmstypes.Endpoint{MongoDbSettings: &dmstypes.MongoDbSettings{AuthType: dmstypes.AuthTypeValuePassword}}, "password", nil, nil},
		{"neptune", dmstypes.Endpoint{NeptuneSettings: &dmstypes.NeptuneSettings{IamAuthEnabled: aws.Bool(false)}}, nil, false, nil},
		{"neptune with iam", dmstypes.Endpoint{NeptuneSettings: &dmstypes.NeptuneSettings{IamAuthEnabled: aws.Bool(true)}}, nil, true, nil},
		{"redis", dmstypes.Endpoint{RedisSettings: &dmstypes.RedisSettings{SslSecurityProtocol: dmstypes.SslSecurityProtocolValuePlaintext}}, nil, nil, "plaintext"},
		{"redis with tls", dmstypes.Endpoint{RedisSettings: &dmstypes.RedisSettings{SslSecurityProtocol: dmstypes.SslSecurityProtocolValueSslEncryption}}, nil, nil, "ssl-encryption"},
		// Synthetic: settings that leave the value out, and an engine without any; no target showed this.
		{"unset", dmstypes.Endpoint{MongoDbSettings: &dmstypes.MongoDbSettings{}, NeptuneSettings: &dmstypes.NeptuneSettings{}, RedisSettings: &dmstypes.RedisSettings{}}, nil, nil, nil},
		{"other engine", dmstypes.Endpoint{}, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.endpoint.EndpointArn = aws.String("arn:aws:dms:us-east-1:123456789012:endpoint:" + tc.name)
			ep, err := newMqlAwsDmsEndpoint(testRuntime(), "us-east-1", "123456789012", tc.endpoint)
			require.NoError(t, err)
			value := func(null bool, v any) any {
				if null {
					return nil
				}
				return v
			}
			assert.Equal(t, tc.mongo, value(ep.MongoDbAuthType.IsNull(), ep.MongoDbAuthType.Data))
			assert.Equal(t, tc.neptune, value(ep.NeptuneIamAuthEnabled.IsNull(), ep.NeptuneIamAuthEnabled.Data))
			assert.Equal(t, tc.redis, value(ep.RedisSslSecurityProtocol.IsNull(), ep.RedisSslSecurityProtocol.Data))
		})
	}
}

func TestDmsTaskLogging(t *testing.T) {
	for _, tc := range []struct {
		name       string
		settings   string
		enabled    any
		severities any
	}{
		// Synthetic: the documented example, shortened; no target showed this.
		{
			"logging on", `{"Logging":{"EnableLogging":true,"LogComponents":[{"Id":"SOURCE_CAPTURE","Severity":"LOGGER_SEVERITY_DEFAULT"},{"Id":"TARGET_APPLY","Severity":"LOGGER_SEVERITY_ERROR"}],"CloudWatchLogGroup":null}}`,
			true, map[string]any{"SOURCE_CAPTURE": "LOGGER_SEVERITY_DEFAULT", "TARGET_APPLY": "LOGGER_SEVERITY_ERROR"},
		},
		// Synthetic: logging off without components; no target showed this.
		{"logging off", `{"Logging":{"EnableLogging":false,"LogComponents":[]}}`, false, map[string]any{}},
		// Synthetic: settings without a logging section, none at all, and broken ones; no target showed this.
		{"no logging section", `{"TargetMetadata":{}}`, nil, nil},
		{"no settings", "", nil, nil},
		{"broken settings", `{"Logging":`, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			enabled, severities := dmsTaskLogging(tc.settings)
			assert.Equal(t, tc.enabled, enabled.Value)
			assert.Equal(t, tc.severities, severities.Value)
		})
	}
}

func TestDmsRedisEndpointServerAndPort(t *testing.T) {
	// Measured: a Redis target endpoint, us-west-2, 2026-12-30.
	// describe-endpoints has no top-level ServerName or Port for it, only the
	// ones inside RedisSettings.
	ep, err := newMqlAwsDmsEndpoint(testRuntime(), "us-west-2", "123456789012", dmstypes.Endpoint{
		EndpointArn: aws.String("arn:aws:dms:us-west-2:123456789012:endpoint:REDIS"),
		EngineName:  aws.String("redis"),
		RedisSettings: &dmstypes.RedisSettings{
			ServerName:          aws.String("redis.mqlv0943.invalid"),
			Port:                6379,
			SslSecurityProtocol: dmstypes.SslSecurityProtocolValueSslEncryption,
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "redis.mqlv0943.invalid", ep.ServerName.Data)
	assert.Equal(t, int64(6379), ep.Port.Data)

	// Synthetic: top-level values win when the API sends them; no target showed this.
	ep, err = newMqlAwsDmsEndpoint(testRuntime(), "us-west-2", "123456789012", dmstypes.Endpoint{
		EndpointArn:   aws.String("arn:aws:dms:us-west-2:123456789012:endpoint:REDIS2"),
		ServerName:    aws.String("top.example"),
		Port:          aws.Int32(7000),
		RedisSettings: &dmstypes.RedisSettings{ServerName: aws.String("inner.example"), Port: 6379},
	})
	require.NoError(t, err)
	assert.Equal(t, "top.example", ep.ServerName.Data)
	assert.Equal(t, int64(7000), ep.Port.Data)
}

func TestDmsReplicationInstanceInitResolvesTheScannedAsset(t *testing.T) {
	// Synthetic: the connection cannot make a call, so the init has to answer
	// from the resource the lister cached under the ARN of the asset.
	const assetArn = "arn:aws:dms:us-east-1:123456789012:rep:ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	runtime := testAwsIdentifierRuntime(connection.PlatformDmsReplicationinstance, "asset", []string{assetArn})
	runtime.Resources = &syncx.Map[plugin.Resource]{}
	listed, err := CreateResource(runtime, ResourceAwsDmsReplicationInstance, map[string]*llx.RawData{"__id": llx.StringData(assetArn), "arn": llx.StringData(assetArn)})
	require.NoError(t, err)

	_, got, err := initAwsDmsReplicationInstance(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Same(t, listed, got)

	// An asset of another platform does not lend its ARN.
	other := testAwsIdentifierRuntime(connection.PlatformAccount, "asset", []string{assetArn})
	_, _, err = initAwsDmsReplicationInstance(other, map[string]*llx.RawData{})
	assert.ErrorContains(t, err, "required to fetch")
}

func TestDmsEndpointInitResolvesTheScannedAsset(t *testing.T) {
	// Synthetic: the connection cannot make a call, so the init has to answer
	// from the resource the lister cached under the ARN of the asset.
	const assetArn = "arn:aws:dms:us-east-1:123456789012:endpoint:ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	runtime := testAwsIdentifierRuntime(connection.PlatformDmsEndpoint, "asset", []string{assetArn})
	runtime.Resources = &syncx.Map[plugin.Resource]{}
	listed, err := CreateResource(runtime, ResourceAwsDmsEndpoint, map[string]*llx.RawData{"__id": llx.StringData(assetArn), "arn": llx.StringData(assetArn)})
	require.NoError(t, err)

	_, got, err := initAwsDmsEndpoint(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Same(t, listed, got)

	// An asset of another platform does not lend its ARN.
	other := testAwsIdentifierRuntime(connection.PlatformAccount, "asset", []string{assetArn})
	_, _, err = initAwsDmsEndpoint(other, map[string]*llx.RawData{})
	assert.ErrorContains(t, err, "required to fetch")
}
