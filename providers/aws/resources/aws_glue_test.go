// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	glue_types "github.com/aws/aws-sdk-go-v2/service/glue/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestRedactedGlueConnectionProperties(t *testing.T) {
	out := redactedGlueConnectionProperties(map[string]string{
		"PASSWORD":                            "jdbc-secret",
		"KAFKA_SASL_PLAIN_PASSWORD":           "sasl-secret",
		"ENCRYPTED_KAFKA_SASL_SCRAM_PASSWORD": "enc-secret",
		"KAFKA_SOME_FUTURE_PASSWORD":          "future-secret",
		"KAFKA_SASL_GSSAPI_KRB5_REALM_CONF":   "[realms] EXAMPLE.COM = {}",
		"USERNAME":                            "admin",
		"SECRET_ID":                           "arn:aws:secretsmanager:us-west-2:111122223333:secret:db",
		"KAFKA_SASL_SCRAM_SECRETS_ARN":        "arn:aws:secretsmanager:us-west-2:111122223333:secret:scram",
		"KAFKA_CLIENT_KEYSTORE_PASSWORD":      "",
	})
	for _, k := range []string{"PASSWORD", "KAFKA_SASL_PLAIN_PASSWORD", "ENCRYPTED_KAFKA_SASL_SCRAM_PASSWORD", "KAFKA_SOME_FUTURE_PASSWORD", "KAFKA_SASL_GSSAPI_KRB5_REALM_CONF"} {
		assert.Equal(t, "<redacted>", out[k], k)
	}
	assert.Equal(t, "admin", out["USERNAME"])
	assert.Equal(t, "arn:aws:secretsmanager:us-west-2:111122223333:secret:db", out["SECRET_ID"],
		"a secret reference is not a secret")
	assert.Equal(t, "arn:aws:secretsmanager:us-west-2:111122223333:secret:scram", out["KAFKA_SASL_SCRAM_SECRETS_ARN"])
	assert.Equal(t, "", out["KAFKA_CLIENT_KEYSTORE_PASSWORD"], "an empty value stays empty so audits can see it is unset")
}

func TestGlueJobAutoUpgradeFields(t *testing.T) {
	t.Run("job without glueVersion auto", func(t *testing.T) {
		// Synthetic: jobs that do not use glueVersion auto carry no metadata.
		f := glueJobAutoUpgradeFields(nil)
		assert.Equal(t, llx.NilData, f.status)
		assert.Equal(t, llx.NilData, f.sourceVersion)
		assert.Equal(t, llx.NilData, f.targetVersion)
		assert.Equal(t, llx.NilData, f.analysisId)
	})

	t.Run("upgrade waiting for consent", func(t *testing.T) {
		// Synthetic: field shape from the v1.173.0 SDK types; no target showed this.
		f := glueJobAutoUpgradeFields(&glue_types.AutoUpgradeMetadata{
			AnalysisId:    aws.String("analysis-1"),
			SourceVersion: aws.String("4.0"),
			Status:        glue_types.AutoUpgradeStatusWaitingForConsent,
			TargetVersion: aws.String("5.0"),
		})
		assert.Equal(t, "WAITING_FOR_CONSENT", f.status.Value)
		assert.Equal(t, "4.0", f.sourceVersion.Value)
		assert.Equal(t, "5.0", f.targetVersion.Value)
		assert.Equal(t, "analysis-1", f.analysisId.Value)
	})

	t.Run("observing without a target yet", func(t *testing.T) {
		// Synthetic: absent status and target version are null, not empty.
		f := glueJobAutoUpgradeFields(&glue_types.AutoUpgradeMetadata{SourceVersion: aws.String("4.0")})
		assert.Equal(t, llx.NilData, f.status)
		assert.Equal(t, llx.NilData, f.targetVersion)
		assert.Equal(t, "4.0", f.sourceVersion.Value)
	})
}

func TestGlueTablesForbiddenUnderFlag(t *testing.T) {
	// Synthetic: the error shape the SDK returns for a refused GetTables; no
	// live account refused the call for this change.
	denied := awsAPIErr(400, "AccessDeniedException", "User is not authorized to perform: glue:GetTables on resource: arn:aws:glue:us-east-1:111111111111:database/sales")
	boom := errors.New("dial tcp: connection refused")

	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	// Feature off: the raw SDK error, as in v13.
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	assert.Same(t, denied, glueTablesError(denied))
	assert.False(t, errors.Is(glueTablesError(denied), llx.ErrForbidden))

	// Feature on: Forbidden naming the permission; a transport error stays raw.
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	err := glueTablesError(denied)
	require.True(t, errors.Is(err, llx.ErrForbidden), "want Forbidden, got %v", err)
	assert.Equal(t, []string{"glue:GetTables"}, llx.ErrorDetailOf(err).Permissions)
	assert.Same(t, boom, glueTablesError(boom))
}

func TestGlueCredentialBrokerArgs(t *testing.T) {
	// Synthetic: a connection that gets OAuth tokens through an AgentCore credential provider.
	providerArn := "arn:aws:bedrock-agentcore:us-east-1:123456789012:token-vault/default/oauth2credentialprovider/sf"
	args, gotArn := glueCredentialBrokerArgs(&glue_types.AuthenticationConfiguration{
		CredentialBrokerProperties: &glue_types.CredentialBrokerProperties{
			CredentialProviderArn: aws.String(providerArn),
			OAuth2GrantType:       glue_types.OAuth2GrantTypeClientCredentials,
			Scopes:                []string{"api"},
		},
	})
	assert.Equal(t, providerArn, gotArn)
	assert.Equal(t, "CLIENT_CREDENTIALS", args["credentialBrokerGrantType"].Value)
	assert.Equal(t, []any{"api"}, args["credentialBrokerScopes"].Value)

	// Synthetic: OAuth2 authentication without a credential broker.
	args, gotArn = glueCredentialBrokerArgs(&glue_types.AuthenticationConfiguration{AuthenticationType: glue_types.AuthenticationTypeOauth2})
	assert.Empty(t, gotArn)
	assert.Nil(t, args["credentialBrokerGrantType"].Value)
	assert.Nil(t, args["credentialBrokerScopes"].Value)

	// Synthetic: no authentication configuration.
	_, gotArn = glueCredentialBrokerArgs(nil)
	assert.Empty(t, gotArn)
}

func TestGlueJobArn(t *testing.T) {
	// Synthetic: partitions and names an account can hold.
	for _, tt := range []struct{ region, name, arn string }{
		{"us-east-1", "nightly", "arn:aws:glue:us-east-1:123456789012:job/nightly"},
		{"us-gov-west-1", "nightly", "arn:aws-us-gov:glue:us-gov-west-1:123456789012:job/nightly"},
		{"cn-north-1", "etl/daily load:v2", "arn:aws-cn:glue:cn-north-1:123456789012:job/etl/daily load:v2"},
	} {
		assert.Equal(t, tt.arn, glueJobArn(tt.region, "123456789012", tt.name))
		region, name, err := glueJobFromArn(tt.arn)
		require.NoError(t, err)
		assert.Equal(t, tt.region, region)
		assert.Equal(t, tt.name, name)
	}

	for _, bad := range []string{
		"nightly",
		"arn:aws:glue:us-east-1:123456789012:job/",
		"arn:aws:glue:us-east-1:123456789012:crawler/nightly",
		"arn:aws:glue::123456789012:job/nightly",
		"arn:aws:batch:us-east-1:123456789012:job/nightly",
	} {
		_, _, err := glueJobFromArn(bad)
		assert.Error(t, err, bad)
	}
}

func TestGlueResourcePolicyExternalAccountPrincipals(t *testing.T) {
	// Synthetic: no target showed these policies; the cases are in
	// checkExternalAccountPrincipals. Glue returns the policy without an ARN,
	// so the owner is the account the policy was listed in.
	checkExternalAccountPrincipals(t, func(doc, account string) externalAccountsSubject {
		r := &mqlAwsGlueResourcePolicy{
			MqlRuntime:   testRuntime(),
			Region:       setString("us-east-1"),
			PolicyInJson: setString(doc),
		}
		r.__id = "glue/resource-policy/us-east-1/example-hash"
		r.accountID = account
		return externalAccountsSubject{r.externalAccountPrincipals, &r.ExternalAccountPrincipals, &r.PolicyStatements}
	})
}

func TestNewGlueResourcePolicyKeepsItsAccount(t *testing.T) {
	// Synthetic: a GetResourcePolicies entry as account 111122223333 lists
	// it; no target showed this. The entry has no ARN, so the account the
	// policy was listed in is all that tells the owner from the other account.
	policy, err := newMqlAwsGlueResourcePolicy(testRuntime(), "us-east-1", "111122223333", glue_types.GluePolicy{
		PolicyHash:   aws.String("example-hash"),
		PolicyInJson: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::111122223333:root","arn:aws:iam::444455556666:root"]},"Action":"glue:GetTable","Resource":"arn:aws:glue:us-east-1:111122223333:catalog"}]}`),
	})
	require.NoError(t, err)
	got, err := policy.externalAccountPrincipals()
	require.NoError(t, err)
	assert.Equal(t, []any{"444455556666"}, got)
}
