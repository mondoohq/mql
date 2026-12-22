// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol"
	bacctypes "github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
)

func TestCapacityProviderIdFromArn(t *testing.T) {
	tests := []struct {
		name    string
		arn     string
		want    string
		wantErr bool
	}{
		{
			name: "standard capacity provider arn",
			arn:  "arn:aws:bedrock-agentcore:us-east-1:123456789012:capacity-provider/cp-abc123",
			want: "cp-abc123",
		},
		{
			name: "id containing a dash and digits",
			arn:  "arn:aws:bedrock-agentcore:eu-west-1:123456789012:capacity-provider/prod-fleet-01",
			want: "prod-fleet-01",
		},
		{
			name:    "no slash separator",
			arn:     "arn:aws:bedrock-agentcore:us-east-1:123456789012:capacity-provider",
			wantErr: true,
		},
		{
			name:    "trailing slash leaves an empty id",
			arn:     "arn:aws:bedrock-agentcore:us-east-1:123456789012:capacity-provider/",
			wantErr: true,
		},
		{
			name:    "empty arn",
			arn:     "",
			wantErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := capacityProviderIdFromArn(test.arn)
			if test.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, test.want, got)
		})
	}
}

func TestRateConfigsToDicts(t *testing.T) {
	t.Run("nil list yields an empty list, not nil", func(t *testing.T) {
		got := rateConfigsToDicts(nil)
		require.NotNil(t, got)
		assert.Empty(t, got)
	})

	t.Run("renders rate and period", func(t *testing.T) {
		got := rateConfigsToDicts([]bacctypes.RateConfig{
			{Rate: convert.ToPtr(float64(100)), Period: bacctypes.PeriodSecond},
			{Rate: convert.ToPtr(float64(50000)), Period: bacctypes.PeriodMinute},
		})
		require.Len(t, got, 2)
		assert.Equal(t, map[string]any{"rate": float64(100), "period": "second"}, got[0])
		assert.Equal(t, map[string]any{"rate": float64(50000), "period": "minute"}, got[1])
	})

	t.Run("nil rate degrades to zero rather than panicking", func(t *testing.T) {
		got := rateConfigsToDicts([]bacctypes.RateConfig{{Period: bacctypes.PeriodSecond}})
		require.Len(t, got, 1)
		assert.Equal(t, map[string]any{"rate": float64(0), "period": "second"}, got[0])
	})
}

func TestAgentRuntimePlatformVersion(t *testing.T) {
	v := "1.2.3"
	empty := ""
	tests := []struct {
		name   string
		detail *bedrockagentcorecontrol.GetAgentRuntimeOutput
		want   *string
	}{
		{name: "nil response", detail: nil, want: nil},
		{name: "absent value", detail: &bedrockagentcorecontrol.GetAgentRuntimeOutput{}, want: nil},
		{name: "empty value", detail: &bedrockagentcorecontrol.GetAgentRuntimeOutput{PlatformVersion: &empty}, want: nil},
		{name: "reported value", detail: &bedrockagentcorecontrol.GetAgentRuntimeOutput{PlatformVersion: &v}, want: &v},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := agentRuntimePlatformVersion(tc.detail)
			if tc.want == nil {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, "1.2.3", *got)
		})
	}
}

func TestMemoryDeliveryStreamArns(t *testing.T) {
	// Synthetic: no stream delivery configured.
	t.Run("nil", func(t *testing.T) {
		assert.Empty(t, memoryDeliveryStreamArns(nil))
	})

	// Synthetic: two Kinesis destinations, one entry without an ARN, and an
	// unknown union member the SDK may return for a newer destination kind.
	t.Run("kinesis destinations", func(t *testing.T) {
		got := memoryDeliveryStreamArns(&bacctypes.StreamDeliveryResources{
			Resources: []bacctypes.StreamDeliveryResource{
				&bacctypes.StreamDeliveryResourceMemberKinesis{Value: bacctypes.KinesisResource{
					DataStreamArn: convert.ToPtr("arn:aws:kinesis:us-east-1:123456789012:stream/memory-a"),
				}},
				&bacctypes.StreamDeliveryResourceMemberKinesis{Value: bacctypes.KinesisResource{}},
				&bacctypes.UnknownUnionMember{Tag: "eventBridge"},
				&bacctypes.StreamDeliveryResourceMemberKinesis{Value: bacctypes.KinesisResource{
					DataStreamArn: convert.ToPtr("arn:aws:kinesis:us-east-1:123456789012:stream/memory-b"),
				}},
			},
		})
		assert.Equal(t, []string{
			"arn:aws:kinesis:us-east-1:123456789012:stream/memory-a",
			"arn:aws:kinesis:us-east-1:123456789012:stream/memory-b",
		}, got)
	})
}

func TestAgentRuntimeEnvironmentVariableNames(t *testing.T) {
	// Synthetic: no AgentCore runtime existed in the test account; values must never be returned.
	got := agentRuntimeEnvironmentVariableNames(map[string]string{
		"OPENAI_API_KEY": "sk-secret",
		"LOG_LEVEL":      "debug",
	})
	assert.Equal(t, []any{"LOG_LEVEL", "OPENAI_API_KEY"}, got)
	assert.NotContains(t, got, "sk-secret")

	// Synthetic: absent map reads as an empty list, not null.
	assert.Equal(t, []any{}, agentRuntimeEnvironmentVariableNames(nil))
}

func TestAgentRuntimeAllowedPortRanges(t *testing.T) {
	// Synthetic: the AllowedPort union carries either a single port or an inclusive range.
	got := agentRuntimeAllowedPortRanges([]bacctypes.AllowedPort{
		&bacctypes.AllowedPortMemberPort{Value: 8080},
		&bacctypes.AllowedPortMemberPortRange{Value: bacctypes.PortRange{From: aws.Int32(9000), To: aws.Int32(9010)}},
		// Synthetic: a range missing a bound is skipped rather than reported as 0.
		&bacctypes.AllowedPortMemberPortRange{Value: bacctypes.PortRange{From: aws.Int32(10000)}},
		// Synthetic: a union member this SDK does not model is skipped.
		&bacctypes.UnknownUnionMember{Tag: "future"},
	})
	assert.Equal(t, []agentRuntimePortRange{{from: 8080, to: 8080}, {from: 9000, to: 9010}}, got)

	assert.Empty(t, agentRuntimeAllowedPortRanges(nil))
}

func TestAgentRuntimeArtifactOf(t *testing.T) {
	t.Run("container image", func(t *testing.T) {
		// Synthetic: no AgentCore runtime existed in the test account.
		info := agentRuntimeArtifactOf(&bacctypes.AgentRuntimeArtifactMemberContainerConfiguration{
			Value: bacctypes.ContainerConfiguration{ContainerUri: aws.String("123456789012.dkr.ecr.us-east-1.amazonaws.com/agent:v1")},
		})
		require.NotNil(t, info.containerUri)
		assert.Equal(t, "123456789012.dkr.ecr.us-east-1.amazonaws.com/agent:v1", *info.containerUri)
		assert.Nil(t, info.codeRuntime)
		assert.Nil(t, info.codeBucket)
		assert.Nil(t, info.codeS3Prefix)
	})

	t.Run("code package in s3", func(t *testing.T) {
		// Synthetic: no AgentCore runtime existed in the test account.
		info := agentRuntimeArtifactOf(&bacctypes.AgentRuntimeArtifactMemberCodeConfiguration{
			Value: bacctypes.CodeConfiguration{
				Runtime:    bacctypes.AgentManagedRuntimeTypePython312,
				EntryPoint: []string{"main.py"},
				Code: &bacctypes.CodeMemberS3{Value: bacctypes.S3Location{
					Bucket: aws.String("agent-code"),
					Prefix: aws.String("builds/agent.zip"),
				}},
			},
		})
		assert.Nil(t, info.containerUri)
		require.NotNil(t, info.codeRuntime)
		assert.Equal(t, "PYTHON_3_12", *info.codeRuntime)
		assert.Equal(t, []string{"main.py"}, info.codeEntryPoint)
		require.NotNil(t, info.codeBucket)
		assert.Equal(t, "agent-code", *info.codeBucket)
		require.NotNil(t, info.codeS3Prefix)
		assert.Equal(t, "builds/agent.zip", *info.codeS3Prefix)
	})

	t.Run("absent artifact and empty strings read as null", func(t *testing.T) {
		// Synthetic: no artifact, and a container member with an empty URI.
		assert.Equal(t, agentRuntimeArtifactInfo{}, agentRuntimeArtifactOf(nil))
		info := agentRuntimeArtifactOf(&bacctypes.AgentRuntimeArtifactMemberContainerConfiguration{
			Value: bacctypes.ContainerConfiguration{ContainerUri: aws.String("")},
		})
		assert.Nil(t, info.containerUri)
	})
}

func TestAgentCoreListError(t *testing.T) {
	// Synthetic: error shapes as the SDK returns them.
	denied := awsAPIErr(403, "AccessDeniedException", "User is not authorized to perform: bedrock-agentcore:ListGatewayTargets")
	boom := errors.New("dial tcp: connection refused")

	require.NoError(t, agentCoreListError(denied, "bedrock-agentcore:ListGatewayTargets"),
		"without structured errors a denial returns the items read so far")
	assert.ErrorIs(t, agentCoreListError(boom, "bedrock-agentcore:ListGatewayTargets"), boom)

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	err := agentCoreListError(denied, "bedrock-agentcore:ListGatewayTargets")
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.ErrorIs(t, agentCoreListError(boom, "bedrock-agentcore:ListGatewayTargets"), boom)
	assert.False(t, errors.Is(agentCoreListError(boom, "bedrock-agentcore:ListGatewayTargets"), llx.ErrForbidden))
}

func TestAgentRuntimeCpuArchitectures(t *testing.T) {
	// Synthetic: a runtime declaring both architectures.
	got := agentRuntimeCpuArchitectures(&bedrockagentcorecontrol.GetAgentRuntimeOutput{
		CpuConfigurations: []bacctypes.CpuConfiguration{
			{Architecture: bacctypes.AgentRuntimeArchitectureArm64},
			{Architecture: bacctypes.AgentRuntimeArchitectureX8664},
		},
	})
	assert.Equal(t, []any{"ARM64", "X86_64"}, got)

	// Synthetic: no CPU configuration and no response read as empty.
	assert.Equal(t, []any{}, agentRuntimeCpuArchitectures(&bedrockagentcorecontrol.GetAgentRuntimeOutput{}))
	assert.Equal(t, []any{}, agentRuntimeCpuArchitectures(nil))
}

// Synthetic: OAuth2 provider configurations as GetOauth2CredentialProvider documents them.
func TestOauth2ProviderConfigOf(t *testing.T) {
	t.Run("nil configuration", func(t *testing.T) {
		c := oauth2ProviderConfigOf(nil)
		assert.Nil(t, c.clientId)
		assert.Empty(t, c.discoveryUrl)
		assert.Nil(t, c.clientAuthenticationMethod)
		assert.Nil(t, c.refreshBeforeExpirySeconds)
		assert.Empty(t, c.privateEndpoint.kind)
	})

	t.Run("custom vendor", func(t *testing.T) {
		c := oauth2ProviderConfigOf(&bacctypes.Oauth2ProviderConfigOutputMemberCustomOauth2ProviderConfig{Value: bacctypes.CustomOauth2ProviderConfigOutput{
			ClientId:                   aws.String("client-1"),
			OauthDiscovery:             &bacctypes.Oauth2DiscoveryMemberDiscoveryUrl{Value: "https://idp.example.com/.well-known/openid-configuration"},
			ClientAuthenticationMethod: bacctypes.ClientAuthenticationMethodTypePrivateKeyJwt,
			TokenRefreshConfig:         &bacctypes.TokenRefreshConfigType{RefreshBeforeExpirySeconds: aws.Int32(300)},
			PrivateEndpoint: &bacctypes.PrivateEndpointMemberManagedVpcResource{Value: bacctypes.ManagedVpcResource{
				VpcIdentifier: aws.String("vpc-0abc"),
			}},
		}})
		require.NotNil(t, c.clientId)
		assert.Equal(t, "client-1", *c.clientId)
		assert.Equal(t, "https://idp.example.com/.well-known/openid-configuration", c.discoveryUrl)
		require.NotNil(t, c.clientAuthenticationMethod)
		assert.Equal(t, "PRIVATE_KEY_JWT", *c.clientAuthenticationMethod)
		require.NotNil(t, c.refreshBeforeExpirySeconds)
		assert.Equal(t, int32(300), *c.refreshBeforeExpirySeconds)
		assert.Equal(t, "managedVpcResource", c.privateEndpoint.kind)
		assert.Equal(t, "vpc-0abc", c.privateEndpoint.vpcId)
	})

	t.Run("custom vendor without optional settings", func(t *testing.T) {
		c := oauth2ProviderConfigOf(&bacctypes.Oauth2ProviderConfigOutputMemberCustomOauth2ProviderConfig{Value: bacctypes.CustomOauth2ProviderConfigOutput{
			ClientId: aws.String(""),
			OauthDiscovery: &bacctypes.Oauth2DiscoveryMemberAuthorizationServerMetadata{Value: bacctypes.Oauth2AuthorizationServerMetadata{
				Issuer: aws.String("https://idp.example.com"),
			}},
		}})
		assert.Nil(t, c.clientId, "empty client ID reads as absent")
		assert.Empty(t, c.discoveryUrl, "explicit metadata has no discovery URL")
		assert.Nil(t, c.clientAuthenticationMethod)
		assert.Nil(t, c.refreshBeforeExpirySeconds)
	})

	t.Run("built-in vendor", func(t *testing.T) {
		c := oauth2ProviderConfigOf(&bacctypes.Oauth2ProviderConfigOutputMemberGithubOauth2ProviderConfig{Value: bacctypes.GithubOauth2ProviderConfigOutput{
			ClientId:       aws.String("gh-client"),
			OauthDiscovery: &bacctypes.Oauth2DiscoveryMemberDiscoveryUrl{Value: "https://github.com/.well-known"},
		}})
		require.NotNil(t, c.clientId)
		assert.Equal(t, "gh-client", *c.clientId)
		assert.Equal(t, "https://github.com/.well-known", c.discoveryUrl)
		assert.Nil(t, c.refreshBeforeExpirySeconds)
	})
}

func TestAgentRuntimeAuthorizerType(t *testing.T) {
	// Synthetic: both states of the authorizer, a union member a later API
	// version could add, and a runtime that was not read.
	assert.Equal(t, "AWS_IAM", agentRuntimeAuthorizerType(&bedrockagentcorecontrol.GetAgentRuntimeOutput{}))
	assert.Equal(t, "CUSTOM_JWT", agentRuntimeAuthorizerType(&bedrockagentcorecontrol.GetAgentRuntimeOutput{
		AuthorizerConfiguration: &bacctypes.AuthorizerConfigurationMemberCustomJWTAuthorizer{},
	}))
	assert.Empty(t, agentRuntimeAuthorizerType(&bedrockagentcorecontrol.GetAgentRuntimeOutput{
		AuthorizerConfiguration: &bacctypes.UnknownUnionMember{Tag: "other"},
	}))
	assert.Empty(t, agentRuntimeAuthorizerType(nil))
}
