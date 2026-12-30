// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Every case in this file is synthetic: no live bucket was read. The account
// and user IDs are made up.
const (
	ossTestOwner   = "1000000000000001"
	ossTestForeign = "2000000000000002"
	ossTestUser    = "3000000000000003"
)

func TestConditionValues(t *testing.T) {
	// Synthetic: a single string value.
	assert.Equal(t, []string{"vpc-example"}, conditionValues("vpc-example"))
	// Synthetic: a list keeps its strings and drops values of other types.
	assert.Equal(t, []string{"192.0.2.0/24", "198.51.100.7"}, conditionValues([]any{"192.0.2.0/24", true, "198.51.100.7"}))
	// Synthetic: a value that is neither a string nor a list.
	assert.Empty(t, conditionValues(map[string]any{"a": "b"}))
	assert.Empty(t, conditionValues(nil))
}

func TestOssConditionLimitsSource(t *testing.T) {
	for _, tc := range []struct {
		name      string
		condition map[string]any
		want      bool
	}{
		// Synthetic: a statement without a condition.
		{"no condition", nil, false},
		// Synthetic: a source address range.
		{"source ip range", map[string]any{"IpAddress": map[string]any{"acs:SourceIp": []any{"192.0.2.0/24"}}}, true},
		// Synthetic: a single address written as a string, not a list.
		{"source ip string", map[string]any{"IpAddress": map[string]any{"acs:SourceIp": "192.0.2.10"}}, true},
		// Synthetic: a range that covers every IPv4 address limits nothing.
		{"source ip anywhere", map[string]any{"IpAddress": map[string]any{"acs:SourceIp": []any{"0.0.0.0/0"}}}, false},
		// Synthetic: two halves that together cover every IPv4 address.
		{"source ip two halves", map[string]any{"IpAddress": map[string]any{"acs:SourceIp": []any{"0.0.0.0/1", "128.0.0.0/1"}}}, false},
		// Synthetic: a value that is not an address is not taken as a limit.
		{"source ip unreadable", map[string]any{"IpAddress": map[string]any{"acs:SourceIp": []any{"192.0.2.0/24", "office"}}}, false},
		// Synthetic: an empty value list.
		{"source ip empty", map[string]any{"IpAddress": map[string]any{"acs:SourceIp": []any{}}}, false},
		// Synthetic: the negated operator names who is kept out, not who is let in.
		{"source ip negated", map[string]any{"NotIpAddress": map[string]any{"acs:SourceIp": []any{"192.0.2.0/24"}}}, false},
		// Synthetic: a source VPC.
		{"source vpc", map[string]any{"StringEquals": map[string]any{"acs:SourceVpc": []any{"vpc-example"}}}, true},
		// Synthetic: a blank VPC value.
		{"source vpc blank", map[string]any{"StringEquals": map[string]any{"acs:SourceVpc": []any{" "}}}, false},
		// Synthetic: the negated operator on the VPC key.
		{"source vpc negated", map[string]any{"StringNotEquals": map[string]any{"acs:SourceVpc": []any{"vpc-example"}}}, false},
		// Synthetic: a transport condition says nothing about the caller.
		{"secure transport", map[string]any{"Bool": map[string]any{"acs:SecureTransport": []any{"true"}}}, false},
		// Synthetic: a key this code does not count.
		{"other key", map[string]any{"StringEquals": map[string]any{"acs:UserAgent": []any{"example"}}}, false},
		// Synthetic: one limiting entry next to one that is not counted.
		{"mixed", map[string]any{
			"Bool":      map[string]any{"acs:SecureTransport": []any{"true"}},
			"IpAddress": map[string]any{"acs:SourceIp": []any{"192.0.2.0/24"}},
		}, true},
		// Synthetic: an operator whose body is not an object.
		{"malformed operator", map[string]any{"IpAddress": "acs:SourceIp"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ossConditionLimitsSource(tc.condition))
		})
	}
}

func TestOssPolicyHasWildcardGrant(t *testing.T) {
	for _, tc := range []struct {
		name string
		doc  string
		want bool
	}{
		// Synthetic: an unconditional grant to everyone.
		{"wildcard", `{"Statement":[{"Effect":"Allow","Principal":["*"],"Action":["oss:GetObject"],"Resource":["acs:oss:*:1000000000000001:example/*"]}]}`, true},
		// Synthetic: the same grant limited to a source range.
		{"wildcard with source ip", `{"Statement":[{"Effect":"Allow","Principal":["*"],"Action":["oss:GetObject"],"Resource":["*"],"Condition":{"IpAddress":{"acs:SourceIp":["192.0.2.0/24"]}}}]}`, false},
		// Synthetic: a transport condition does not clear the grant.
		{"wildcard with transport condition", `{"Statement":[{"Effect":"Allow","Principal":["*"],"Action":["oss:GetObject"],"Resource":["*"],"Condition":{"Bool":{"acs:SecureTransport":["true"]}}}]}`, true},
		// Synthetic: a denying statement for everyone is not a grant.
		{"wildcard deny", `{"Statement":[{"Effect":"Deny","Principal":["*"],"Action":["oss:*"],"Resource":["*"]}]}`, false},
		// Synthetic: a named principal only.
		{"named principal", `{"Statement":[{"Effect":"Allow","Principal":["2000000000000002"],"Action":["oss:GetObject"],"Resource":["*"]}]}`, false},
		// Synthetic: a limited statement followed by an unlimited one.
		{"second statement open", `{"Statement":[
			{"Effect":"Allow","Principal":["*"],"Action":["oss:GetObject"],"Resource":["*"],"Condition":{"StringEquals":{"acs:SourceVpc":["vpc-example"]}}},
			{"Effect":"Allow","Principal":["*"],"Action":["oss:ListObjects"],"Resource":["*"]}]}`, true},
		// Synthetic: a policy with no statements.
		{"no statements", `{"Version":"1","Statement":[]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ossPolicyHasWildcardGrant(mustParsePolicy(t, tc.doc)))
		})
	}
}

func TestOssPrincipalNamedAccount(t *testing.T) {
	// Synthetic: a RAM name carrying an account.
	assert.Equal(t, ossTestForeign, ossPrincipalNamedAccount("acs:ram::2000000000000002:role/example"))
	// Synthetic: the same shape under the arn prefix.
	assert.Equal(t, ossTestForeign, ossPrincipalNamedAccount("arn:sts::2000000000000002:assumed-role/example/session"))
	// Synthetic: a wildcarded account names no account.
	assert.Empty(t, ossPrincipalNamedAccount("acs:ram::*:role/example"))
	// Synthetic: a bare ID is not a name.
	assert.Empty(t, ossPrincipalNamedAccount(ossTestForeign))
	// Synthetic: a name cut short before its relative ID.
	assert.Empty(t, ossPrincipalNamedAccount("acs:ram::2000000000000002"))
	// Synthetic: another prefix with the same number of fields.
	assert.Empty(t, ossPrincipalNamedAccount("urn:ram::2000000000000002:role/example"))
}

func TestOssExternalPrincipals(t *testing.T) {
	users := func() (map[string]struct{}, error) {
		return map[string]struct{}{ossTestUser: {}}, nil
	}
	neverAsked := func() (map[string]struct{}, error) {
		t.Fatal("the RAM users were listed although no bare foreign ID was named")
		return nil, nil
	}

	for _, tc := range []struct {
		name  string
		doc   string
		users func() (map[string]struct{}, error)
		want  []string
	}{
		// Synthetic: the owner, by ID and by name, and the wildcard are not external.
		{"owner and wildcard", `{"Statement":[{"Effect":"Allow","Principal":["1000000000000001","*","acs:ram::1000000000000001:role/example","arn:sts::1000000000000001:assumed-role/example/session"],"Action":["oss:GetObject"],"Resource":["*"]}]}`, neverAsked, []string{}},
		// Synthetic: a RAM user of the scanned account, named by bare ID.
		{"own ram user", `{"Statement":[{"Effect":"Allow","Principal":["3000000000000003"],"Action":["oss:GetObject"],"Resource":["*"]}]}`, users, []string{}},
		// Synthetic: a bare ID that is neither the owner nor one of its users.
		{"foreign bare id", `{"Statement":[{"Effect":"Allow","Principal":["3000000000000003","2000000000000002"],"Action":["oss:GetObject"],"Resource":["*"]}]}`, users, []string{ossTestForeign}},
		// Synthetic: names of another account, sorted and listed once.
		{"foreign names", `{"Statement":[
			{"Effect":"Allow","Principal":["arn:sts::2000000000000002:assumed-role/example/session","acs:ram::2000000000000002:role/example"],"Action":["oss:GetObject"],"Resource":["*"]},
			{"Effect":"Allow","Principal":["acs:ram::2000000000000002:role/example"],"Action":["oss:ListObjects"],"Resource":["*"]}]}`, neverAsked,
			[]string{"acs:ram::2000000000000002:role/example", "arn:sts::2000000000000002:assumed-role/example/session"}},
		// Synthetic: a denying statement grants nothing.
		{"deny skipped", `{"Statement":[{"Effect":"Deny","Principal":["2000000000000002"],"Action":["oss:*"],"Resource":["*"]}]}`, neverAsked, []string{}},
		// Synthetic: an entry that names no account is listed.
		{"unattributed", `{"Statement":[{"Effect":"Allow","Principal":{"Service":["example.aliyuncs.com"]},"Action":["oss:GetObject"],"Resource":["*"]}]}`, neverAsked, []string{"example.aliyuncs.com"}},
		// Synthetic: a padded entry is listed trimmed.
		{"padded", `{"Statement":[{"Effect":"Allow","Principal":[" 2000000000000002 "],"Action":["oss:GetObject"],"Resource":["*"]}]}`, users, []string{ossTestForeign}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ossExternalPrincipals(mustParsePolicy(t, tc.doc), ossTestOwner, tc.users)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	// Synthetic: the RAM users are listed once for a policy naming several bare IDs.
	t.Run("users listed once", func(t *testing.T) {
		calls := 0
		_, err := ossExternalPrincipals(mustParsePolicy(t, `{"Statement":[{"Effect":"Allow","Principal":["2000000000000002","3000000000000003","4000000000000004"],"Action":["oss:GetObject"],"Resource":["*"]}]}`), ossTestOwner,
			func() (map[string]struct{}, error) {
				calls++
				return nil, nil
			})
		require.NoError(t, err)
		assert.Equal(t, 1, calls)
	})

	// Synthetic: a failed user listing is not turned into a list of principals.
	t.Run("users unreadable", func(t *testing.T) {
		failure := errors.New("users unreadable")
		got, err := ossExternalPrincipals(mustParsePolicy(t, `{"Statement":[{"Effect":"Allow","Principal":["2000000000000002"],"Action":["oss:GetObject"],"Resource":["*"]}]}`), ossTestOwner,
			func() (map[string]struct{}, error) { return nil, failure })
		require.ErrorIs(t, err, failure)
		assert.Nil(t, got)
	})
}

const ossTestInfo = `<BucketInfo><Bucket><Name>example</Name><Owner><ID>1000000000000001</ID></Owner></Bucket></BucketInfo>`

// ossTestRamUsers puts a RAM user list into the runtime, so that a bucket field
// reads it without a RAM client.
func ossTestRamUsers(t *testing.T, runtime *plugin.Runtime, userIDs ...string) {
	t.Helper()
	ram, err := CreateResource(runtime, "alicloud.ram", map[string]*llx.RawData{})
	require.NoError(t, err)
	users := []any{}
	for _, id := range userIDs {
		user, err := CreateResource(runtime, "alicloud.ram.user", map[string]*llx.RawData{
			"__id":   llx.StringData("user-" + id),
			"userId": llx.StringData(id),
		})
		require.NoError(t, err)
		users = append(users, user)
	}
	ram.(*mqlAlicloudRam).Users = plugin.TValue[[]any]{Data: users, State: plugin.StateIsSet}
}

func TestOssBucketPolicyFields(t *testing.T) {
	// Synthetic: a policy with one open statement, one grant to another
	// account and one to a RAM user of the scanned account.
	doc := ossAnswer{200, `{"Version":"1","Statement":[
		{"Effect":"Allow","Principal":["*"],"Action":["oss:GetObject"],"Resource":["acs:oss:*:1000000000000001:example/*"]},
		{"Effect":"Allow","Principal":["2000000000000002","3000000000000003"],"Action":["oss:ListObjects"],"Resource":["acs:oss:*:1000000000000001:example"],"Condition":{"IpAddress":{"acs:SourceIp":["192.0.2.0/24"]}}}]}`}

	t.Run("policy attached", func(t *testing.T) {
		bucket, calls := testOssBucket(t, map[string]ossAnswer{"policy": doc, "bucketInfo": {200, ossTestInfo}})
		ossTestRamUsers(t, bucket.MqlRuntime, ossTestUser)

		statements := bucket.GetPolicyStatements()
		require.NoError(t, statements.Error)
		require.Len(t, statements.Data, 2)
		second := statements.Data[1].(*mqlAlicloudRamPolicyStatement)
		assert.Equal(t, "Allow", second.Effect.Data)
		assert.Equal(t, []any{"oss:ListObjects"}, second.Action.Data)
		assert.Equal(t, map[string]any{"": []any{ossTestForeign, ossTestUser}}, second.Principal.Data)
		assert.Equal(t, "oss/example/1", second.MqlID())

		wildcard := bucket.GetHasWildcardPolicy()
		require.NoError(t, wildcard.Error)
		assert.False(t, wildcard.IsNull())
		assert.True(t, wildcard.Data)

		external := bucket.GetExternalPrincipals()
		require.NoError(t, external.Error)
		assert.Equal(t, []any{ossTestForeign}, external.Data)

		assert.Equal(t, 1, calls["policy"], "the three fields share one read of the policy")
	})

	// Synthetic: a bucket without a policy.
	t.Run("no policy", func(t *testing.T) {
		bucket, _ := testOssBucket(t, map[string]ossAnswer{"bucketInfo": {200, ossTestInfo}})

		statements := bucket.GetPolicyStatements()
		require.NoError(t, statements.Error)
		assert.False(t, statements.IsNull())
		assert.Empty(t, statements.Data)

		wildcard := bucket.GetHasWildcardPolicy()
		require.NoError(t, wildcard.Error)
		assert.True(t, wildcard.IsNull(), "no policy is not a policy without a wildcard grant")

		external := bucket.GetExternalPrincipals()
		require.NoError(t, external.Error)
		assert.True(t, external.IsNull())
	})

	// Synthetic: the credential may not read the policy.
	t.Run("policy refused", func(t *testing.T) {
		bucket, _ := testOssBucket(t, map[string]ossAnswer{"policy": ossDenied, "bucketInfo": {200, ossTestInfo}})
		for name, read := range map[string]func() (bool, error){
			"policyStatements":   func() (bool, error) { v := bucket.GetPolicyStatements(); return v.IsNull(), v.Error },
			"hasWildcardPolicy":  func() (bool, error) { v := bucket.GetHasWildcardPolicy(); return v.IsNull(), v.Error },
			"externalPrincipals": func() (bool, error) { v := bucket.GetExternalPrincipals(); return v.IsNull(), v.Error },
		} {
			null, err := read()
			require.NoError(t, err, name)
			assert.True(t, null, name)
		}
	})

	// Synthetic: the same refusal with structured errors on.
	t.Run("policy refused with structured errors", func(t *testing.T) {
		enableStructuredErrors(t)
		bucket, _ := testOssBucket(t, map[string]ossAnswer{"policy": ossDenied})
		require.ErrorIs(t, bucket.GetPolicyStatements().Error, llx.ErrForbidden)
		require.ErrorIs(t, bucket.GetHasWildcardPolicy().Error, llx.ErrForbidden)
		require.ErrorIs(t, bucket.GetExternalPrincipals().Error, llx.ErrForbidden)
	})

	// Synthetic: a document that is not a policy.
	t.Run("policy unparseable", func(t *testing.T) {
		bucket, _ := testOssBucket(t, map[string]ossAnswer{"policy": {200, `{"Statement":`}})
		require.Error(t, bucket.GetPolicyStatements().Error)
		require.Error(t, bucket.GetHasWildcardPolicy().Error)
	})

	// Synthetic: the bucket details carry no owner.
	t.Run("owner unknown", func(t *testing.T) {
		bucket, _ := testOssBucket(t, map[string]ossAnswer{"policy": doc, "bucketInfo": ossInfo})
		external := bucket.GetExternalPrincipals()
		require.NoError(t, external.Error)
		assert.True(t, external.IsNull(), "without the owner no principal can be called external")
	})
}
