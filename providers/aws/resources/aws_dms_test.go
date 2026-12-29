// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	dmstypes "github.com/aws/aws-sdk-go-v2/service/databasemigrationservice/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
