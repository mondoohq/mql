// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol/document"
	bacctypes "github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPolicyDefinitionOf(t *testing.T) {
	// Synthetic: one definition per union member.
	kind, stmt := policyDefinitionOf(&bacctypes.PolicyDefinitionMemberCedar{
		Value: bacctypes.CedarPolicy{Statement: aws.String(`permit(principal, action, resource);`)},
	})
	assert.Equal(t, "cedar", kind)
	assert.Equal(t, `permit(principal, action, resource);`, aws.ToString(stmt))

	kind, stmt = policyDefinitionOf(&bacctypes.PolicyDefinitionMemberPolicy{
		Value: bacctypes.PolicyStatement{Statement: aws.String(`forbid(principal, action, resource);`)},
	})
	assert.Equal(t, "policy", kind)
	assert.Equal(t, `forbid(principal, action, resource);`, aws.ToString(stmt))

	kind, stmt = policyDefinitionOf(&bacctypes.PolicyDefinitionMemberPolicyGeneration{
		Value: bacctypes.PolicyGenerationDetails{PolicyGenerationId: aws.String("gen-1")},
	})
	assert.Equal(t, "policyGeneration", kind)
	assert.Nil(t, stmt)

	kind, stmt = policyDefinitionOf(nil)
	assert.Empty(t, kind)
	assert.Nil(t, stmt)
}

func TestTokenVaultKey(t *testing.T) {
	// Synthetic: customer-managed key.
	kt, keyArn := tokenVaultKey(&bacctypes.KmsConfiguration{
		KeyType:   bacctypes.KeyTypeCustomerManagedKey,
		KmsKeyArn: aws.String("arn:aws:kms:us-east-1:123456789012:key/k1"),
	})
	assert.Equal(t, "CustomerManagedKey", aws.ToString(kt))
	assert.Equal(t, "arn:aws:kms:us-east-1:123456789012:key/k1", keyArn)

	// Synthetic: a service-managed key never resolves to a KMS key, even if an ARN is echoed.
	kt, keyArn = tokenVaultKey(&bacctypes.KmsConfiguration{
		KeyType:   bacctypes.KeyTypeServiceManagedKey,
		KmsKeyArn: aws.String("arn:aws:kms:us-east-1:111111111111:key/svc"),
	})
	assert.Equal(t, "ServiceManagedKey", aws.ToString(kt))
	assert.Empty(t, keyArn)

	// Synthetic: no KMS configuration reads as null, not an assumed default.
	kt, keyArn = tokenVaultKey(nil)
	assert.Nil(t, kt)
	assert.Empty(t, keyArn)
}

func TestGuardrailProviderArgs(t *testing.T) {
	engineArn := "arn:aws:bedrock-agentcore:us-east-1:123456789012:policy-engine/pe-1"

	t.Run("built-in provider on iam", func(t *testing.T) {
		// Synthetic: shape of the built-in BedrockGuardrails provider as the SDK documents it.
		windowSize := document.NewLazyDocument(512)
		args, apiKeyArn, err := guardrailProviderArgs(engineArn, "BedrockGuardrails", bacctypes.PolicyInformationProviderConfiguration{
			CredentialProvider: &bacctypes.PolicyInformationProviderCredentialProviderMemberIam{},
			Url:                aws.String("https://bedrock-runtime.us-east-1.amazonaws.com"),
			ProviderCapabilities: map[string]bacctypes.PolicyInformationProviderCapability{
				"CheckPoint::PromptAttack": {},
				"CheckPoint::Custom":       {},
			},
			Settings: map[string]document.Interface{"windowSize": windowSize},
		})
		require.NoError(t, err)
		assert.Empty(t, apiKeyArn)
		assert.Equal(t, engineArn+"/guardrailProvider/BedrockGuardrails", args["__id"].Value)
		assert.Equal(t, "BedrockGuardrails", args["providerId"].Value)
		assert.Equal(t, "iam", args["credentialType"].Value)
		assert.Equal(t, "https://bedrock-runtime.us-east-1.amazonaws.com", args["url"].Value)
		assert.Equal(t, []any{"CheckPoint::Custom", "CheckPoint::PromptAttack"}, args["checks"].Value, "checks are sorted")
		assert.Equal(t, map[string]any{"windowSize": float64(512)}, args["settings"].Value)
	})

	t.Run("third-party provider on an api key", func(t *testing.T) {
		// Synthetic: third-party provider authenticated by an API-key credential provider.
		keyArn := "arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/apikeycredentialprovider/vendor"
		args, apiKeyArn, err := guardrailProviderArgs(engineArn, "Vendor", bacctypes.PolicyInformationProviderConfiguration{
			CredentialProvider: &bacctypes.PolicyInformationProviderCredentialProviderMemberApiKey{
				Value: bacctypes.PolicyInformationProviderApiKeyCredentialProvider{Arn: aws.String(keyArn)},
			},
		})
		require.NoError(t, err)
		assert.Equal(t, keyArn, apiKeyArn)
		assert.Equal(t, "apiKey", args["credentialType"].Value)
		assert.Nil(t, args["url"].Value)
		assert.Equal(t, []any{}, args["checks"].Value)
		assert.Equal(t, map[string]any{}, args["settings"].Value)
	})

	t.Run("unknown credential member", func(t *testing.T) {
		// Synthetic: credential provider member this SDK does not know.
		args, apiKeyArn, err := guardrailProviderArgs(engineArn, "Other", bacctypes.PolicyInformationProviderConfiguration{
			CredentialProvider: &bacctypes.UnknownUnionMember{Tag: "other"},
		})
		require.NoError(t, err)
		assert.Empty(t, apiKeyArn)
		assert.Nil(t, args["credentialType"].Value)
	})
}
