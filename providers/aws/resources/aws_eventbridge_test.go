// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestEventBusKmsKeyNullForAwsOwnedKey(t *testing.T) {
	// Measured: DescribeEventBus on the default bus returns no
	// KmsKeyIdentifier, us-east-1, 2026-12-03.
	b := &mqlAwsEventbridgeEventBus{}
	b.fetched = true
	b.desc = &eventbridge.DescribeEventBusOutput{}
	got, err := b.kmsKey()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, b.KmsKey.IsNull())
}

func TestEventBusPolicy(t *testing.T) {
	// Synthetic: a bus with a policy and one without; no target showed these.
	doc := `{"Version":"2012-10-17","Statement":[{"Sid":"open","Effect":"Allow","Principal":"*","Action":"events:PutEvents","Resource":"arn:aws:events:us-east-1:123456789012:event-bus/default"}]}`
	b := &mqlAwsEventbridgeEventBus{}
	b.fetched = true
	b.desc = &eventbridge.DescribeEventBusOutput{Policy: aws.String(doc)}
	got, err := b.policy()
	require.NoError(t, err)
	assert.Equal(t, doc, got)

	b.desc = &eventbridge.DescribeEventBusOutput{}
	got, err = b.policy()
	require.NoError(t, err)
	assert.Empty(t, got)
}

// 111122223333 owns the bus in the tests below.
const testEventBusArn = "arn:aws:events:us-east-1:111122223333:event-bus/orders"

// eventBusWithPolicyDocument builds a bus whose DescribeEventBus answer
// already holds doc, so the policy fields run their real path (policy,
// policyStatements, predicate) without a connection. An empty doc is a bus
// without a policy.
func eventBusWithPolicyDocument(doc string) *mqlAwsEventbridgeEventBus {
	b := &mqlAwsEventbridgeEventBus{
		MqlRuntime: testRuntime(),
		Arn:        setString(testEventBusArn),
	}
	b.fetched = true
	b.desc = &eventbridge.DescribeEventBusOutput{}
	if doc != "" {
		b.desc.Policy = aws.String(doc)
	}
	return b
}

func eventBusWithPolicy(statements string) *mqlAwsEventbridgeEventBus {
	return eventBusWithPolicyDocument(`{"Version":"2012-10-17","Statement":[` + statements + `]}`)
}

func TestEventBusExternalAccountPrincipals(t *testing.T) {
	// Synthetic: bus policies naming principals of several kinds; no target
	// showed these.
	const res = `"Action":"events:PutEvents","Resource":"` + testEventBusArn + `"`
	for _, tc := range []struct {
		name       string
		statements string
		want       []any
	}{
		// Synthetic: the owner's root names no other account.
		{"own account root", `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::111122223333:root"},` + res + `}`, []any{}},
		// Synthetic: the account given as a root ARN.
		{"another account as an ARN", `{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:root"},` + res + `}`, []any{"444455556666"}},
		// Synthetic: the account given as a bare 12-digit ID.
		{"another account as a bare id", `{"Effect":"Allow","Principal":{"AWS":"444455556666"},` + res + `}`, []any{"444455556666"}},
		// Synthetic: a role ARN counts for its account; the owner's role does not.
		{"own and foreign roles", `{"Effect":"Allow","Principal":{"AWS":["arn:aws:iam::111122223333:role/own","arn:aws:iam::444455556666:role/partner"]},` + res + `}`, []any{"444455556666"}},
		// Synthetic: two statements naming the same account in two forms.
		{"sorted and listed once", `{"Effect":"Allow","Principal":{"AWS":["777788889999","444455556666"]},` + res + `},{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::444455556666:user/a"},` + res + `}`, []any{"444455556666", "777788889999"}},
		// Synthetic: a Deny grants nothing.
		{"denied account", `{"Effect":"Deny","Principal":{"AWS":"444455556666"},` + res + `}`, []any{}},
		// Synthetic: a service principal names no account.
		{"service principal", `{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},` + res + `}`, []any{}},
		// Synthetic: the wildcard is hasWildcardPolicy's to report.
		{"wildcard principal", `{"Effect":"Allow","Principal":"*",` + res + `}`, []any{}},
		// Synthetic: conditions are not evaluated, so an account that appears
		// in one only is not listed.
		{"account in a condition only", `{"Effect":"Allow","Principal":"*",` + res + `,"Condition":{"StringEquals":{"aws:PrincipalAccount":"444455556666"}}}`, []any{}},
		// Synthetic: NotPrincipal lists the accounts the statement leaves out,
		// so they are not read as granted.
		{"account under NotPrincipal", `{"Effect":"Allow","NotPrincipal":{"AWS":"444455556666"},` + res + `}`, []any{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bus := eventBusWithPolicy(tc.statements)
			got, err := bus.externalAccountPrincipals()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.False(t, bus.ExternalAccountPrincipals.IsNull(), "a policy that was read gives an answer, not null")
		})
	}

	// Synthetic: a bus that never had a policy. DescribeEventBus answered
	// without one, which was read and names no one: empty, not null.
	t.Run("no policy", func(t *testing.T) {
		bus := eventBusWithPolicyDocument("")
		got, err := bus.externalAccountPrincipals()
		require.NoError(t, err)
		assert.Equal(t, []any{}, got)
		assert.False(t, bus.ExternalAccountPrincipals.IsNull())
	})

	// Synthetic: a refused DescribeEventBus leaves policyStatements null. An
	// empty list would claim that the policy names no other account.
	t.Run("unread policy is null", func(t *testing.T) {
		bus := eventBusWithPolicyDocument("")
		bus.PolicyStatements = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		got, err := bus.externalAccountPrincipals()
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.True(t, bus.ExternalAccountPrincipals.IsNull())
	})

	// Synthetic: a document that is not a policy is an error, never an empty
	// list.
	t.Run("malformed policy", func(t *testing.T) {
		_, err := eventBusWithPolicyDocument(`{"Statement":[{"Effect":"Allow","Principal":`).externalAccountPrincipals()
		assert.Error(t, err)
	})

	// Synthetic: a bus ARN without an account. Without the owner every
	// account in the policy would count as external, so this is an error.
	t.Run("owner unknown", func(t *testing.T) {
		bus := eventBusWithPolicy(`{"Effect":"Allow","Principal":{"AWS":"444455556666"},` + res + `}`)
		bus.Arn = setString("arn:aws:events:us-east-1::event-bus/orders")
		_, err := bus.externalAccountPrincipals()
		assert.Error(t, err)
	})
}

func TestEventBusHasWildcardPolicy(t *testing.T) {
	// Synthetic: bus policies with a wildcard principal, alone and under each
	// condition key that confines it; no target showed these.
	const open = `{"Effect":"Allow","Principal":"*","Action":"events:PutEvents","Resource":"` + testEventBusArn + `"`
	cond := func(operator, key, value string) string {
		return open + `,"Condition":{"` + operator + `":{"` + key + `":"` + value + `"}}}`
	}
	for _, tc := range []struct {
		name       string
		statements string
		want       bool
	}{
		// Synthetic: both spellings of the wildcard, with no condition.
		{"star", open + `}`, true},
		{"AWS star", `{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"events:PutEvents","Resource":"*"}`, true},
		// Synthetic: one case per condition key that names who the caller is.
		{"aws:SourceArn", cond("ArnEquals", "aws:SourceArn", "arn:aws:events:us-east-1:111122223333:rule/forward"), false},
		{"aws:SourceAccount", cond("StringEquals", "aws:SourceAccount", "111122223333"), false},
		{"aws:SourceOwner", cond("StringEquals", "aws:SourceOwner", "111122223333"), false},
		{"aws:PrincipalOrgID", cond("StringEquals", "aws:PrincipalOrgID", "o-exampleorgid"), false},
		{"aws:PrincipalAccount", cond("StringEquals", "aws:PrincipalAccount", "444455556666"), false},
		{"aws:SourceVpc", cond("StringEquals", "aws:SourceVpc", "vpc-0example"), false},
		{"aws:SourceVpce", cond("StringEquals", "aws:SourceVpce", "vpce-0example"), false},
		// Synthetic: a condition that says nothing about the caller.
		{"unrelated condition", cond("StringEquals", "aws:RequestedRegion", "us-east-1"), true},
		// Synthetic: a negated operator admits everyone outside the value.
		{"negated operator", cond("StringNotEquals", "aws:PrincipalOrgID", "o-exampleorgid"), true},
		// Synthetic: a value that matches every organization confines no one.
		{"condition value matches all", cond("StringLike", "aws:PrincipalOrgID", "*"), true},
		// Synthetic: a Deny for everyone grants nothing.
		{"deny", `{"Effect":"Deny","Principal":"*","Action":"events:PutEvents","Resource":"*"}`, false},
		// Synthetic: an Allow with NotPrincipal admits everyone but the listed
		// account, so it reads as a wildcard grant.
		{"allow with NotPrincipal", `{"Effect":"Allow","NotPrincipal":{"AWS":"444455556666"},"Action":"events:PutEvents","Resource":"*"}`, true},
		// Synthetic: named principals only.
		{"named account", `{"Effect":"Allow","Principal":{"AWS":"444455556666"},"Action":"events:PutEvents","Resource":"*"}`, false},
		{"service principal", `{"Effect":"Allow","Principal":{"Service":"events.amazonaws.com"},"Action":"events:PutEvents","Resource":"*"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bus := eventBusWithPolicy(tc.statements)
			got, err := bus.hasWildcardPolicy()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			assert.False(t, bus.HasWildcardPolicy.IsNull(), "a policy that was read gives an answer, not null")
		})
	}

	// Synthetic: a bus without a policy was read and grants no one: false.
	t.Run("no policy", func(t *testing.T) {
		bus := eventBusWithPolicyDocument("")
		got, err := bus.hasWildcardPolicy()
		require.NoError(t, err)
		assert.False(t, got)
		assert.False(t, bus.HasWildcardPolicy.IsNull())
	})

	// Synthetic: a refused DescribeEventBus leaves the answer null.
	t.Run("unread policy is null", func(t *testing.T) {
		bus := eventBusWithPolicyDocument("")
		bus.PolicyStatements = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		_, err := bus.hasWildcardPolicy()
		require.NoError(t, err)
		assert.True(t, bus.HasWildcardPolicy.IsNull())
	})

	// Synthetic: a document that is not a policy is an error, never false.
	t.Run("malformed policy", func(t *testing.T) {
		_, err := eventBusWithPolicyDocument(`{"Statement":"nothing"`).hasWildcardPolicy()
		assert.Error(t, err)
	})
}
