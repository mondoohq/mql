// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const (
	trustOwnAccount     = "111122223333"
	trustGithubProvider = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
	trustEksProvider    = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE"
)

// trustStatement wraps one statement body in a trust policy document.
func trustStatement(statement string) string {
	return `{"Version":"2012-10-17","Statement":[` + statement + `]}`
}

// No case below was read from a live account. The documents follow the trust
// policy shapes of the AWS, GitHub Actions and EKS documentation, written from
// memory.
func TestAnalyzeRoleTrustPolicyCrossAccount(t *testing.T) {
	tests := []struct {
		name         string
		policy       string
		wantAccounts []string
		wantWildcard bool
	}{
		{
			// Synthetic: another account's root with no condition.
			name:         "other account without condition",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole"}`),
			wantAccounts: []string{"444455556666"},
		},
		{
			// Synthetic: the bare account ID form of a principal, and a role
			// ARN of a second account, listed once each and sorted.
			name:         "bare account id and role arn",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":["777788889999","arn:aws:iam::444455556666:role/ci","arn:aws:iam::444455556666:root"]},"Action":"sts:AssumeRole"}`),
			wantAccounts: []string{"444455556666", "777788889999"},
		},
		{
			// Synthetic: the third-party pattern with an external ID.
			name:         "external id required",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"Unique-3rd-Party-Id"}}}`),
			wantAccounts: []string{},
		},
		{
			// Synthetic: condition keys are case-insensitive.
			name:         "external id key in another case",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"stringequals":{"STS:externalid":"Unique-3rd-Party-Id"}}}`),
			wantAccounts: []string{},
		},
		{
			// Synthetic: a wildcard external ID accepts every value.
			name:         "external id wildcard",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"StringLike":{"sts:ExternalId":"*"}}}`),
			wantAccounts: []string{"444455556666"},
		},
		{
			// Synthetic: IfExists is true for a caller that passes no
			// external ID.
			name:         "external id if exists",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"StringEqualsIfExists":{"sts:ExternalId":"Unique-3rd-Party-Id"}}}`),
			wantAccounts: []string{"444455556666"},
		},
		{
			// Synthetic: a negated operator names the one value that is
			// refused, not a value that is required.
			name:         "external id not equals",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"StringNotEquals":{"sts:ExternalId":"blocked"}}}`),
			wantAccounts: []string{"444455556666"},
		},
		{
			// Synthetic: MFA required with the Bool operator.
			name:         "mfa present",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"Bool":{"aws:MultiFactorAuthPresent":"true"}}}`),
			wantAccounts: []string{},
		},
		{
			// Synthetic: BoolIfExists lets a request without the MFA key
			// through.
			name:         "mfa present if exists",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"BoolIfExists":{"aws:MultiFactorAuthPresent":"true"}}}`),
			wantAccounts: []string{"444455556666"},
		},
		{
			// Synthetic: the value false asks for a request without MFA.
			name:         "mfa present false",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"Bool":{"aws:MultiFactorAuthPresent":false}}}`),
			wantAccounts: []string{"444455556666"},
		},
		{
			// Synthetic: an MFA age limit is only met by an MFA session.
			name:         "mfa age",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"NumericLessThan":{"aws:MultiFactorAuthAge":"3600"}}}`),
			wantAccounts: []string{},
		},
		{
			// Synthetic: an organization condition is neither an external ID
			// nor MFA.
			name:         "wildcard with organization condition",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-abcd1234ef"}}}`),
			wantAccounts: []string{},
			wantWildcard: true,
		},
		{
			// Synthetic: the string form of the wildcard principal.
			name:         "wildcard principal string",
			policy:       trustStatement(`{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRole"}`),
			wantAccounts: []string{},
			wantWildcard: true,
		},
		{
			// Synthetic: a wildcard principal behind an external ID.
			name:         "wildcard with external id",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"Unique-3rd-Party-Id"}}}`),
			wantAccounts: []string{},
		},
		{
			// Synthetic: the role's own account, as root and as a role.
			name:         "own account",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::111122223333:root","arn:aws:iam::111122223333:role/deployer"]},"Action":"sts:AssumeRole"}`),
			wantAccounts: []string{},
		},
		{
			// Synthetic: the EC2 service role trust policy.
			name:         "service principal",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}`),
			wantAccounts: []string{},
		},
		{
			// Synthetic: a Deny statement grants nothing.
			name:         "deny",
			policy:       trustStatement(`{"Effect":"Deny","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole"}`),
			wantAccounts: []string{},
		},
		{
			// Synthetic: NotPrincipal is not read as trust.
			name:         "not principal",
			policy:       trustStatement(`{"Effect":"Allow","NotPrincipal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole"}`),
			wantAccounts: []string{},
		},
		{
			// Synthetic: a federated provider of another account is not an
			// AWS principal, even under an action pattern that covers
			// sts:AssumeRole.
			name:         "federated principal of another account",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::444455556666:saml-provider/ExampleOrgSSOProvider"},"Action":"sts:*"}`),
			wantAccounts: []string{},
		},
		{
			// Synthetic: a statement that only lets the account tag a
			// session does not let it assume the role.
			name:         "other action only",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:TagSession"}`),
			wantAccounts: []string{},
		},
		{
			// Synthetic: action names are case-insensitive and may hold
			// wildcards.
			name:         "wildcard action",
			policy:       trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":["STS:Assume*","sts:TagSession"]}`),
			wantAccounts: []string{"444455556666"},
		},
		{
			// Synthetic: each statement is judged alone, so the external ID
			// of the first does not cover the second.
			name: "one unconditioned statement among conditioned ones",
			policy: trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"Unique-3rd-Party-Id"}}},` +
				`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::777788889999:root"},"Action":"sts:AssumeRole"}`),
			wantAccounts: []string{"777788889999"},
		},
		{
			// Synthetic: the grammar allows a single statement object in
			// place of the list.
			name:         "single statement object",
			policy:       `{"Version":"2012-10-17","Statement":{"Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"sts:AssumeRole"}}`,
			wantAccounts: []string{"444455556666"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := analyzeRoleTrustPolicy(tt.policy, trustOwnAccount)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAccounts, got.unconditionedExternalAccounts)
			assert.Equal(t, tt.wantWildcard, got.unconditionedWildcardPrincipal)
			assert.Equal(t, tt.wantWildcard || len(tt.wantAccounts) > 0, got.hasUnconditionedCrossAccountTrust())
			assert.Empty(t, got.oidcProviderArns)
		})
	}
}

func TestAnalyzeRoleTrustPolicyOidc(t *testing.T) {
	tests := []struct {
		name          string
		policy        string
		wantProviders []string
		wantUnscoped  []string
	}{
		{
			// Synthetic: GitHub Actions trust that checks the audience only,
			// which every repository on GitHub presents.
			name:          "github audience only",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}`),
			wantProviders: []string{trustGithubProvider},
			wantUnscoped:  []string{trustGithubProvider},
		},
		{
			// Synthetic: GitHub Actions trust with no condition at all.
			name:          "github no condition",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity"}`),
			wantProviders: []string{trustGithubProvider},
			wantUnscoped:  []string{trustGithubProvider},
		},
		{
			// Synthetic: GitHub Actions trust scoped to one repository.
			name:          "github subject pattern",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"},"StringLike":{"token.actions.githubusercontent.com:sub":"repo:octo-org/octo-repo:*"}}}`),
			wantProviders: []string{trustGithubProvider},
			wantUnscoped:  []string{},
		},
		{
			// Synthetic: a StringLike subject of only a wildcard matches
			// every repository.
			name:          "github subject wildcard",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"*"}}}`),
			wantProviders: []string{trustGithubProvider},
			wantUnscoped:  []string{trustGithubProvider},
		},
		{
			// Synthetic: one wildcard among the values is enough, since the
			// values of a condition are alternatives.
			name:          "github subject list with wildcard",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":["repo:octo-org/octo-repo:*","*"]}}}`),
			wantProviders: []string{trustGithubProvider},
			wantUnscoped:  []string{trustGithubProvider},
		},
		{
			// Synthetic: condition keys and operators are case-insensitive,
			// and ForAnyValue is a qualifier of the same operator.
			name:          "github subject key in another case",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"ForAnyValue:stringlike":{"Token.Actions.GitHubUserContent.com:SUB":"repo:octo-org/*"}}}`),
			wantProviders: []string{trustGithubProvider},
			wantUnscoped:  []string{},
		},
		{
			// Synthetic: IfExists is true for a token without the key, so it
			// is not counted as a limit.
			name:          "github subject if exists",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEqualsIfExists":{"token.actions.githubusercontent.com:sub":"repo:octo-org/octo-repo:ref:refs/heads/main"}}}`),
			wantProviders: []string{trustGithubProvider},
			wantUnscoped:  []string{trustGithubProvider},
		},
		{
			// Synthetic: IfExists beside a Null condition that demands the
			// key is a limit.
			name:          "github subject if exists with null false",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEqualsIfExists":{"token.actions.githubusercontent.com:sub":"repo:octo-org/octo-repo:ref:refs/heads/main"},"Null":{"token.actions.githubusercontent.com:sub":"false"}}}`),
			wantProviders: []string{trustGithubProvider},
			wantUnscoped:  []string{},
		},
		{
			// Synthetic: a negated operator shuts one subject out and lets
			// every other one in.
			name:          "github subject not equals",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringNotEquals":{"token.actions.githubusercontent.com:sub":"repo:octo-org/octo-repo:pull_request"}}}`),
			wantProviders: []string{trustGithubProvider},
			wantUnscoped:  []string{trustGithubProvider},
		},
		{
			// Synthetic: EKS IAM roles for service accounts, bound to one
			// service account. The issuer holds a path.
			name:          "eks irsa with subject",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustEksProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE:sub":"system:serviceaccount:default:my-service-account","oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE:aud":"sts.amazonaws.com"}}}`),
			wantProviders: []string{trustEksProvider},
			wantUnscoped:  []string{},
		},
		{
			// Synthetic: EKS trust that every service account of the
			// cluster can use.
			name:          "eks irsa audience only",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustEksProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE:aud":"sts.amazonaws.com"}}}`),
			wantProviders: []string{trustEksProvider},
			wantUnscoped:  []string{trustEksProvider},
		},
		{
			// Synthetic: the subject condition of another provider does not
			// limit this one.
			name:          "subject of another provider",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustEksProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:octo-org/octo-repo:ref:refs/heads/main"}}}`),
			wantProviders: []string{trustEksProvider},
			wantUnscoped:  []string{trustEksProvider},
		},
		{
			// Synthetic: each statement is judged alone. The scoped GitHub
			// statement does not cover the unscoped EKS statement.
			name: "scoped and unscoped statements",
			policy: trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringLike":{"token.actions.githubusercontent.com:sub":"repo:octo-org/*"}}},` +
				`{"Effect":"Allow","Principal":{"Federated":"` + trustEksProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity"}`),
			wantProviders: []string{trustEksProvider, trustGithubProvider},
			wantUnscoped:  []string{trustEksProvider},
		},
		{
			// Synthetic: SAML federation is not OIDC.
			name:          "saml provider",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"arn:aws:iam::111122223333:saml-provider/ExampleOrgSSOProvider"},"Action":"sts:AssumeRoleWithSAML","Condition":{"StringEquals":{"SAML:aud":"https://signin.aws.amazon.com/saml"}}}`),
			wantProviders: []string{},
			wantUnscoped:  []string{},
		},
		{
			// Synthetic: Amazon Cognito is named by host and has no IAM OIDC
			// provider, so it is not judged.
			name:          "cognito identity",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"cognito-identity.amazonaws.com"},"Action":"sts:AssumeRoleWithWebIdentity"}`),
			wantProviders: []string{},
			wantUnscoped:  []string{},
		},
		{
			// Synthetic: a Deny statement grants nothing.
			name:          "deny",
			policy:        trustStatement(`{"Effect":"Deny","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity"}`),
			wantProviders: []string{},
			wantUnscoped:  []string{},
		},
		{
			// Synthetic: a statement that does not cover
			// sts:AssumeRoleWithWebIdentity cannot be used with a token.
			name:          "assume role action only",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRole"}`),
			wantProviders: []string{},
			wantUnscoped:  []string{},
		},
		{
			// Synthetic: a provider ARN under the AWS principal type is not
			// a federated principal.
			name:          "provider arn as aws principal",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"AWS":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity"}`),
			wantProviders: []string{},
			wantUnscoped:  []string{},
		},
		{
			// Synthetic: NotAction covers every action it does not name.
			name:          "not action",
			policy:        trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"NotAction":"sts:AssumeRoleWithSAML"}`),
			wantProviders: []string{trustGithubProvider},
			wantUnscoped:  []string{trustGithubProvider},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := analyzeRoleTrustPolicy(tt.policy, trustOwnAccount)
			require.NoError(t, err)
			assert.Equal(t, tt.wantProviders, got.oidcProviderArns)
			assert.Equal(t, tt.wantUnscoped, got.oidcProviderArnsWithoutSubject)
			assert.False(t, got.hasUnconditionedCrossAccountTrust())
		})
	}
}

func TestAnalyzeRoleTrustPolicyEncoding(t *testing.T) {
	doc := trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole"}`)

	// Synthetic: IAM returns the trust policy URL-encoded.
	got, err := analyzeRoleTrustPolicy(url.QueryEscape(doc), trustOwnAccount)
	require.NoError(t, err)
	assert.Equal(t, []string{"444455556666"}, got.unconditionedExternalAccounts)

	// Synthetic: a document cut off in the middle is an error, not a policy
	// without findings.
	_, err = analyzeRoleTrustPolicy(doc[:len(doc)-20], trustOwnAccount)
	assert.Error(t, err)

	// Synthetic: a principal of a type the grammar does not have.
	_, err = analyzeRoleTrustPolicy(trustStatement(`{"Effect":"Allow","Principal":{"AWS":{"nested":true}},"Action":"sts:AssumeRole"}`), trustOwnAccount)
	assert.Error(t, err)
}

func TestOidcIssuerFromProviderArn(t *testing.T) {
	tests := []struct {
		name      string
		principal string
		want      string
		wantOk    bool
	}{
		// Synthetic: an issuer that is a host.
		{"github", trustGithubProvider, "token.actions.githubusercontent.com", true},
		// Synthetic: an issuer with a path, as EKS clusters have.
		{"eks", trustEksProvider, "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B71EXAMPLE", true},
		// Synthetic: the China partition.
		{"china partition", "arn:aws-cn:iam::111122223333:oidc-provider/gitlab.example.com", "gitlab.example.com", true},
		// Synthetic: a SAML provider is not an OIDC provider.
		{"saml", "arn:aws:iam::111122223333:saml-provider/ExampleOrgSSOProvider", "", false},
		// Synthetic: a built-in web identity provider, named by host.
		{"host", "accounts.google.com", "", false},
		// Synthetic: an ARN with no issuer after the prefix.
		{"empty issuer", "arn:aws:iam::111122223333:oidc-provider/", "", false},
		// Synthetic: the resource of another service that starts the same.
		{"other service", "arn:aws:sts::111122223333:oidc-provider/example.com", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := oidcIssuerFromProviderArn(tt.principal)
			assert.Equal(t, tt.wantOk, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestStatementCoversAction(t *testing.T) {
	// Synthetic: every case is an Action or NotAction element form of the
	// policy grammar; none was read from an account.
	assert.True(t, statementCoversAction([]string{"sts:AssumeRole"}, nil, trustActionAssumeRole))
	assert.True(t, statementCoversAction([]string{"sts:*"}, nil, trustActionAssumeRole))
	assert.True(t, statementCoversAction([]string{"*"}, nil, trustActionAssumeRoleWebIdentity))
	assert.False(t, statementCoversAction([]string{"sts:AssumeRole"}, nil, trustActionAssumeRoleWebIdentity))
	assert.False(t, statementCoversAction([]string{"sts:AssumeRoleWithWebIdentity"}, nil, trustActionAssumeRole))
	assert.False(t, statementCoversAction(nil, nil, trustActionAssumeRole))
	assert.True(t, statementCoversAction(nil, []string{"sts:TagSession"}, trustActionAssumeRole))
	assert.False(t, statementCoversAction(nil, []string{"sts:Assume*"}, trustActionAssumeRole))
	// Action wins when a document has both elements.
	assert.True(t, statementCoversAction([]string{"sts:AssumeRole"}, []string{"sts:AssumeRole"}, trustActionAssumeRole))
}

func TestConditionRequiresMfa(t *testing.T) {
	// Synthetic: condition forms of the policy grammar; none was read from an
	// account.
	mfa := func(op, key string, val any) map[string]any {
		return map[string]any{op: map[string]any{key: val}}
	}
	assert.True(t, conditionRequiresMfa(mfa("Bool", "aws:MultiFactorAuthPresent", "true")))
	assert.True(t, conditionRequiresMfa(mfa("Bool", "aws:MultiFactorAuthPresent", true)))
	assert.True(t, conditionRequiresMfa(mfa("bool", "AWS:multifactorauthpresent", []any{"True"})))
	assert.False(t, conditionRequiresMfa(mfa("Bool", "aws:MultiFactorAuthPresent", "false")))
	assert.False(t, conditionRequiresMfa(mfa("Bool", "aws:MultiFactorAuthPresent", []any{"true", "false"})))
	assert.False(t, conditionRequiresMfa(mfa("Bool", "aws:MultiFactorAuthPresent", []any{})))
	assert.False(t, conditionRequiresMfa(mfa("BoolIfExists", "aws:MultiFactorAuthPresent", "true")))
	assert.False(t, conditionRequiresMfa(mfa("Bool", "aws:SecureTransport", "true")))
	assert.True(t, conditionRequiresMfa(mfa("NumericLessThanEquals", "aws:MultiFactorAuthAge", "3600")))
	assert.False(t, conditionRequiresMfa(mfa("NumericLessThanIfExists", "aws:MultiFactorAuthAge", "3600")))
	assert.False(t, conditionRequiresMfa(mfa("NumericGreaterThan", "aws:MultiFactorAuthAge", "3600")))
	assert.False(t, conditionRequiresMfa(nil))
	// IfExists beside a Null condition that demands the key.
	assert.True(t, conditionRequiresMfa(map[string]any{
		"BoolIfExists": map[string]any{"aws:MultiFactorAuthPresent": "true"},
		"Null":         map[string]any{"aws:MultiFactorAuthPresent": "false"},
	}))
}

// trustRole builds a role that holds only an ARN and a trust policy document,
// the way the role lister stores the document: a parsed map, or a nil map for
// a document IAM did not return or that did not parse.
func trustRole(roleArn string, doc map[string]any) *mqlAwsIamRole {
	r := &mqlAwsIamRole{}
	r.Arn = plugin.TValue[string]{Data: roleArn, State: plugin.StateIsSet}
	r.AssumeRolePolicyDocument = plugin.TValue[any]{Data: doc, State: plugin.StateIsSet}
	return r
}

func TestRoleTrustFields(t *testing.T) {
	const roleArn = "arn:aws:iam::111122223333:role/deployer"

	t.Run("no readable trust policy is null, not false", func(t *testing.T) {
		// Synthetic: decodeIamPolicyDocument yields a nil map for a missing
		// or malformed document.
		r := trustRole(roleArn, decodeIamPolicyDocument(nil))
		crossAccount := r.GetHasCrossAccountTrustWithoutExternalIdOrMfa()
		require.NoError(t, crossAccount.Error)
		assert.True(t, crossAccount.IsNull())
		oidc := r.GetHasOidcTrustWithoutSubjectCondition()
		require.NoError(t, oidc.Error)
		assert.True(t, oidc.IsNull())
		accounts := r.GetExternalAccountsWithoutExternalIdOrMfa()
		require.NoError(t, accounts.Error)
		assert.True(t, accounts.IsNull())
		// The generated getter of a resource list needs a runtime, so the
		// method is called directly.
		providers, err := r.trustedOidcProviders()
		require.NoError(t, err)
		assert.Nil(t, providers)
		assert.True(t, r.TrustedOidcProviders.IsNull())
	})

	t.Run("malformed document is null", func(t *testing.T) {
		// Synthetic: a document cut off in the middle.
		broken := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow"`
		r := trustRole(roleArn, decodeIamPolicyDocument(&broken))
		assert.True(t, r.GetHasCrossAccountTrustWithoutExternalIdOrMfa().IsNull())
		assert.True(t, r.GetHasOidcTrustWithoutSubjectCondition().IsNull())
	})

	t.Run("own account is read from the role arn", func(t *testing.T) {
		// Synthetic: a URL-encoded document, as IAM returns it, that trusts
		// the role's own account and one other.
		doc := url.QueryEscape(trustStatement(`{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::111122223333:root","arn:aws:iam::444455556666:root"]},"Action":"sts:AssumeRole"}`))
		r := trustRole(roleArn, decodeIamPolicyDocument(&doc))
		crossAccount := r.GetHasCrossAccountTrustWithoutExternalIdOrMfa()
		require.NoError(t, crossAccount.Error)
		assert.False(t, crossAccount.IsNull())
		assert.True(t, crossAccount.Data)
		assert.Equal(t, []any{"444455556666"}, r.GetExternalAccountsWithoutExternalIdOrMfa().Data)
		oidc := r.GetHasOidcTrustWithoutSubjectCondition()
		require.NoError(t, oidc.Error)
		assert.False(t, oidc.IsNull())
		assert.False(t, oidc.Data)
		// No provider is named, so the account's provider list is not read
		// and the list is empty, not null.
		providers, err := r.trustedOidcProviders()
		require.NoError(t, err)
		assert.Equal(t, []any{}, providers)
		assert.False(t, r.TrustedOidcProviders.IsNull())
	})

	t.Run("unscoped oidc trust", func(t *testing.T) {
		// Synthetic: GitHub Actions trust with no subject condition.
		doc := trustStatement(`{"Effect":"Allow","Principal":{"Federated":"` + trustGithubProvider + `"},"Action":"sts:AssumeRoleWithWebIdentity"}`)
		r := trustRole(roleArn, decodeIamPolicyDocument(&doc))
		oidc := r.GetHasOidcTrustWithoutSubjectCondition()
		require.NoError(t, oidc.Error)
		assert.True(t, oidc.Data)
		crossAccount := r.GetHasCrossAccountTrustWithoutExternalIdOrMfa()
		require.NoError(t, crossAccount.Error)
		assert.False(t, crossAccount.IsNull())
		assert.False(t, crossAccount.Data)
	})

	t.Run("role arn without an account is an error", func(t *testing.T) {
		// Synthetic: without the owning account every account would count as
		// external.
		doc := trustStatement(`{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},"Action":"sts:AssumeRole"}`)
		r := trustRole("arn:aws:iam:::role/deployer", decodeIamPolicyDocument(&doc))
		assert.Error(t, r.GetHasCrossAccountTrustWithoutExternalIdOrMfa().Error)
	})
}

// trustOidcProvider is an aws.iam.oidcProvider that holds its ARN only, as the
// account's provider list creates it.
func trustOidcProvider(providerArn string) *mqlAwsIamOidcProvider {
	p := &mqlAwsIamOidcProvider{}
	p.Arn = plugin.TValue[string]{Data: providerArn, State: plugin.StateIsSet}
	return p
}

func TestNormalizeOidcIssuer(t *testing.T) {
	tests := []struct {
		name   string
		issuer string
		want   string
	}{
		// Synthetic: an issuer URL with its scheme and a path.
		{"scheme stripped", "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERONE", "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERONE"},
		// Synthetic: the form an IAM OIDC provider ARN holds, without a scheme.
		{"no scheme", "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERONE", "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERONE"},
		// Synthetic: a trailing slash after the path.
		{"trailing slash", "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERONE/", "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERONE"},
		// Synthetic: host and scheme in upper case; the path keeps its case.
		{"host case", "HTTPS://OIDC.EKS.us-east-1.AmazonAWS.com/id/ExampleClusterOne", "oidc.eks.us-east-1.amazonaws.com/id/ExampleClusterOne"},
		// Synthetic: an issuer that is a host alone, with a trailing slash.
		{"host only", "https://Token.Actions.GithubUserContent.com/", "token.actions.githubusercontent.com"},
		// Synthetic: a scheme with nothing after it.
		{"scheme only", "https://", ""},
		// Synthetic: no issuer.
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, normalizeOidcIssuer(tt.issuer))
		})
	}
}

func TestOidcProviderForIssuer(t *testing.T) {
	const (
		clusterOneArn = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERONE"
		clusterTwoArn = "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERTWO"
	)
	// Synthetic: an account with a provider that is no EKS issuer, a SAML
	// ARN that must never match, and the providers of two clusters of one
	// region, which share the host and differ in the path only.
	providers := []*mqlAwsIamOidcProvider{
		nil,
		trustOidcProvider(trustGithubProvider),
		trustOidcProvider("arn:aws:iam::111122223333:saml-provider/oidc.eks.us-east-1.amazonaws.com"),
		trustOidcProvider(clusterOneArn),
		trustOidcProvider(clusterTwoArn),
	}

	tests := []struct {
		name    string
		issuer  string
		wantArn string
	}{
		// Synthetic: the issuer URL of the first cluster.
		{"first cluster", "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERONE", clusterOneArn},
		// Synthetic: the second cluster has the same host; only the path
		// tells the two providers apart.
		{"second cluster", "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERTWO", clusterTwoArn},
		// Synthetic: a trailing slash and an upper-case host.
		{"slash and host case", "https://OIDC.EKS.US-EAST-1.amazonaws.com/id/EXAMPLECLUSTERTWO/", clusterTwoArn},
		// Synthetic: a provider that is a host alone.
		{"host only", "https://token.actions.githubusercontent.com", trustGithubProvider},
		// Synthetic: a cluster whose provider was never created.
		{"no provider for the issuer", "https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERTHREE", ""},
		// Synthetic: the path differs in letter case only, which is another issuer.
		{"path case differs", "https://oidc.eks.us-east-1.amazonaws.com/id/exampleclusterone", ""},
		// Synthetic: the host alone must not match a provider with a path,
		// nor the SAML ARN that carries the host as its name.
		{"host of a provider with a path", "https://oidc.eks.us-east-1.amazonaws.com", ""},
		// Synthetic: the same path in another region.
		{"other region", "https://oidc.eks.eu-west-1.amazonaws.com/id/EXAMPLECLUSTERONE", ""},
		// Synthetic: a cluster that reports no issuer.
		{"no issuer", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := oidcProviderForIssuer(tt.issuer, providers)
			if tt.wantArn == "" {
				assert.Nil(t, got)
				return
			}
			require.NotNil(t, got)
			assert.Equal(t, tt.wantArn, got.Arn.Data)
		})
	}

	// Synthetic: an account without OIDC providers.
	assert.Nil(t, oidcProviderForIssuer("https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLECLUSTERONE", nil))
}
