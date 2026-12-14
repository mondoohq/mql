// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/agentregistrycontrol"
	artypes "github.com/aws/aws-sdk-go-v2/service/agentregistrycontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// measuredJWTRegistryDiscovery is the discovery configuration GetRegistry
// returned for a registry created with a custom JWT authorizer.
// Measured: AWS Agent Registry, us-east-1, agentregistrycontrol v1.12.0, 2026-12-04.
func measuredJWTRegistryDiscovery() *artypes.DiscoveryConfiguration {
	return &artypes.DiscoveryConfiguration{
		AuthorizerType: artypes.RegistryAuthorizerTypeCustomJwt,
		AuthorizerConfiguration: &artypes.AuthorizerConfigurationMemberCustomJWTAuthorizer{
			Value: artypes.CustomJWTAuthorizerConfiguration{
				DiscoveryUrl:    aws.String("https://accounts.google.com/.well-known/openid-configuration"),
				AllowedAudience: []string{"aud-1"},
				AllowedClients:  []string{"client-a", "client-b"},
				AllowedScopes:   []string{"read"},
			},
		},
	}
}

func TestAgentRegistryAuthorizerType(t *testing.T) {
	// Measured: AWS Agent Registry, us-east-1, 2026-12-04.
	assert.Equal(t, "CUSTOM_JWT", agentRegistryAuthorizerType(measuredJWTRegistryDiscovery()))
	// Measured: a registry created without a discovery configuration reports
	// AWS_IAM with no authorizer configuration, in ListRegistries and GetRegistry.
	assert.Equal(t, "AWS_IAM", agentRegistryAuthorizerType(&artypes.DiscoveryConfiguration{
		AuthorizerType: artypes.RegistryAuthorizerTypeAwsIam,
	}))
	// Synthetic: absent discovery configuration; no target showed this.
	assert.Equal(t, "", agentRegistryAuthorizerType(nil))
}

func TestAgentRegistryJWTAuthorizer(t *testing.T) {
	t.Run("custom JWT authorizer", func(t *testing.T) {
		// Measured: AWS Agent Registry, us-east-1, 2026-12-04.
		jwt := agentRegistryJWTAuthorizer(measuredJWTRegistryDiscovery())
		require.NotNil(t, jwt)
		assert.Equal(t, "https://accounts.google.com/.well-known/openid-configuration", *jwt.DiscoveryUrl)
		assert.Equal(t, []string{"client-a", "client-b"}, jwt.AllowedClients)
		assert.Equal(t, []string{"aud-1"}, jwt.AllowedAudience)
		assert.Equal(t, []string{"read"}, jwt.AllowedScopes)
	})
	t.Run("IAM authorizer", func(t *testing.T) {
		// Measured: AWS Agent Registry, us-east-1, 2026-12-04.
		assert.Nil(t, agentRegistryJWTAuthorizer(&artypes.DiscoveryConfiguration{
			AuthorizerType: artypes.RegistryAuthorizerTypeAwsIam,
		}))
	})
	t.Run("ListRegistries summary", func(t *testing.T) {
		// Measured: ListRegistries reports CUSTOM_JWT without the authorizer
		// configuration, so the JWT fields must come from GetRegistry.
		assert.Nil(t, agentRegistryJWTAuthorizer(&artypes.DiscoveryConfiguration{
			AuthorizerType: artypes.RegistryAuthorizerTypeCustomJwt,
		}))
	})
	t.Run("absent discovery configuration", func(t *testing.T) {
		// Synthetic: absent discovery configuration; no target showed this.
		assert.Nil(t, agentRegistryJWTAuthorizer(nil))
	})
}

func TestAgentRegistryAutoApprovalRules(t *testing.T) {
	// Measured: a registry created with APPROVE_ALL, us-east-1, 2026-12-04.
	assert.Equal(t, []any{"APPROVE_ALL"}, agentRegistryAutoApprovalRules(&artypes.ApprovalConfiguration{
		AutoApprovalRules: []artypes.AutoApprovalRule{artypes.AutoApprovalRuleApproveAll},
	}))
	// Measured: a registry created without an approval configuration returns
	// an empty rule list, meaning every record needs manual approval.
	assert.Equal(t, []any{}, agentRegistryAutoApprovalRules(&artypes.ApprovalConfiguration{
		AutoApprovalRules: []artypes.AutoApprovalRule{},
	}))
	// Synthetic: absent approval configuration reads as manual approval, not null; no target showed this.
	assert.Equal(t, []any{}, agentRegistryAutoApprovalRules(nil))
}

// registryWithDetail returns a registry whose GetRegistry response is already
// cached, so the JWT fields resolve without an API call.
func registryWithDetail(discovery *artypes.DiscoveryConfiguration) *mqlAwsAgentRegistryRegistry {
	r := &mqlAwsAgentRegistryRegistry{}
	r.detail = &agentregistrycontrol.GetRegistryOutput{DiscoveryConfiguration: discovery}
	r.fetched.Store(true)
	return r
}

func TestAgentRegistryJWTFieldsNullVersusEmpty(t *testing.T) {
	// Measured: the default registry (AWS_IAM) has no JWT authorizer, so every
	// JWT field reads null through the generated getters.
	t.Run("no JWT authorizer is null", func(t *testing.T) {
		r := registryWithDetail(&artypes.DiscoveryConfiguration{AuthorizerType: artypes.RegistryAuthorizerTypeAwsIam})
		url := r.GetAuthorizerDiscoveryUrl()
		require.NoError(t, url.Error)
		assert.True(t, url.State&plugin.StateIsNull != 0, "authorizerDiscoveryUrl must be null, not an empty string")
		clients := r.GetAllowedClients()
		require.NoError(t, clients.Error)
		assert.True(t, clients.State&plugin.StateIsNull != 0, "allowedClients must be null")
		assert.Nil(t, clients.Data)
	})

	// Synthetic: a JWT authorizer that leaves a list unset; no target showed this.
	t.Run("JWT authorizer with an unset list is empty, not null", func(t *testing.T) {
		r := registryWithDetail(&artypes.DiscoveryConfiguration{
			AuthorizerType: artypes.RegistryAuthorizerTypeCustomJwt,
			AuthorizerConfiguration: &artypes.AuthorizerConfigurationMemberCustomJWTAuthorizer{
				Value: artypes.CustomJWTAuthorizerConfiguration{DiscoveryUrl: aws.String("https://issuer.example.com/.well-known/openid-configuration")},
			},
		})
		scopes := r.GetAllowedScopes()
		require.NoError(t, scopes.Error)
		assert.True(t, scopes.State&plugin.StateIsNull == 0, "allowedScopes must not be null when a JWT authorizer exists")
		assert.Equal(t, []any{}, scopes.Data)
		url := r.GetAuthorizerDiscoveryUrl()
		require.NoError(t, url.Error)
		assert.Equal(t, "https://issuer.example.com/.well-known/openid-configuration", url.Data)
	})

	// Measured: the JWT registry's configured clients.
	t.Run("JWT authorizer lists are returned", func(t *testing.T) {
		r := registryWithDetail(measuredJWTRegistryDiscovery())
		clients := r.GetAllowedClients()
		require.NoError(t, clients.Error)
		assert.Equal(t, []any{"client-a", "client-b"}, clients.Data)
		assert.Equal(t, []any{"aud-1"}, r.GetAllowedAudiences().Data)
		assert.Equal(t, []any{"read"}, r.GetAllowedScopes().Data)
		assert.Equal(t, "https://accounts.google.com/.well-known/openid-configuration", r.GetAuthorizerDiscoveryUrl().Data)
	})
}
