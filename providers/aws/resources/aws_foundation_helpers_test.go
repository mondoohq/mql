// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestAnyStringEquals(t *testing.T) {
	assert.True(t, anyStringEquals([]any{"10.0.0.0/8", "0.0.0.0/0"}, "0.0.0.0/0"))
	assert.False(t, anyStringEquals([]any{"10.0.0.0/8"}, "0.0.0.0/0"))
	assert.False(t, anyStringEquals([]any{}, "0.0.0.0/0"))
}

func TestIpPermissionOpenToInternet(t *testing.T) {
	mk := func(ipv4, ipv6 []any) *mqlAwsEc2SecuritygroupIppermission {
		p := &mqlAwsEc2SecuritygroupIppermission{}
		p.IpRanges = plugin.TValue[[]any]{Data: ipv4, State: plugin.StateIsSet}
		p.Ipv6Ranges = plugin.TValue[[]any]{Data: ipv6, State: plugin.StateIsSet}
		// Pre-resolve the prefix-list field so openToInternet does not lazily
		// compute it, which would dereference a runtime this synthetic resource does
		// not have. The CIDR cases below never reference a prefix list.
		p.PrefixLists = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
		return p
	}

	t.Run("public ipv4", func(t *testing.T) {
		got, err := mk([]any{"0.0.0.0/0"}, nil).openToInternet()
		require.NoError(t, err)
		assert.True(t, got)
	})
	t.Run("public ipv6", func(t *testing.T) {
		got, err := mk([]any{"10.0.0.0/8"}, []any{"::/0"}).openToInternet()
		require.NoError(t, err)
		assert.True(t, got)
	})
	t.Run("private only", func(t *testing.T) {
		got, err := mk([]any{"10.0.0.0/8", "192.168.0.0/16"}, []any{"2001:db8::/32"}).openToInternet()
		require.NoError(t, err)
		assert.False(t, got)
	})
	// Synthetic: the rule's ranges are judged together, so two halves admit the
	// internet although neither is 0.0.0.0/0.
	t.Run("split halves", func(t *testing.T) {
		got, err := mk([]any{"0.0.0.0/1", "128.0.0.0/1"}, nil).openToInternet()
		require.NoError(t, err)
		assert.True(t, got)
	})
	t.Run("aligned /7", func(t *testing.T) {
		got, err := mk([]any{"52.0.0.0/7"}, nil).openToInternet()
		require.NoError(t, err)
		assert.True(t, got)
	})
	// Synthetic: a lone public /8 counted under the old /8 rule; netx does not
	// count it.
	t.Run("lone public /8", func(t *testing.T) {
		got, err := mk([]any{"13.0.0.0/8"}, []any{"2600:1f00::/24"}).openToInternet()
		require.NoError(t, err)
		assert.False(t, got)
	})
	// The deprecated includesPublicSource must answer the same as openToInternet.
	t.Run("includesPublicSource agrees", func(t *testing.T) {
		for _, p := range []*mqlAwsEc2SecuritygroupIppermission{
			mk([]any{"0.0.0.0/0"}, nil),
			mk([]any{"10.0.0.0/8"}, []any{"2001:db8::/32"}),
		} {
			want, err := p.openToInternet()
			require.NoError(t, err)
			got, err := p.includesPublicSource()
			require.NoError(t, err)
			assert.Equal(t, want, got)
		}
	})
}

func TestHasWildcardPrincipal(t *testing.T) {
	assert.True(t, hasWildcardPrincipal(map[string]any{"AWS": []any{"*"}}))
	assert.True(t, hasWildcardPrincipal(map[string]any{"Service": []any{"s3.amazonaws.com", "*"}}))
	assert.False(t, hasWildcardPrincipal(map[string]any{"AWS": []any{"arn:aws:iam::123456789012:root"}}))
	assert.False(t, hasWildcardPrincipal(nil))
}

func TestHasSourceScopingCondition(t *testing.T) {
	tests := []struct {
		name       string
		conditions any
		want       bool
	}{
		{
			name:       "scoped by source account",
			conditions: map[string]any{"StringEquals": map[string]any{"aws:SourceAccount": "123456789012"}},
			want:       true,
		},
		{
			name:       "scoped by source arn (case-insensitive key)",
			conditions: map[string]any{"ArnLike": map[string]any{"AWS:SourceArn": "arn:aws:s3:::bucket"}},
			want:       true,
		},
		{
			name:       "wildcard scoping value does not count",
			conditions: map[string]any{"StringEquals": map[string]any{"aws:SourceArn": "*"}},
			want:       false,
		},
		{
			name:       "wildcard in list value does not count",
			conditions: map[string]any{"StringEquals": map[string]any{"aws:PrincipalOrgID": []any{"*"}}},
			want:       false,
		},
		{
			name:       "unrelated condition key",
			conditions: map[string]any{"StringEquals": map[string]any{"aws:Region": "us-east-1"}},
			want:       false,
		},
		{
			name:       "nil",
			conditions: nil,
			want:       false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, hasSourceScopingCondition(tc.conditions))
		})
	}
}

// TestSourceScopingConditionOperators pins which IAM condition operators narrow
// a grant. Negated forms and Null widen it: StringNotEquals on
// aws:PrincipalOrgID means "allow everyone OUTSIDE my org" and Null means
// "allow principals for which the key is absent", both strictly worse than an
// unconditional public grant.
func TestSourceScopingConditionOperators(t *testing.T) {
	restricts := func(op string) bool {
		return hasSourceScopingCondition(map[string]any{op: map[string]any{"aws:PrincipalOrgID": "o-myorg"}})
	}
	restricting := []string{
		"StringEquals", "stringequals", "StringLike", "StringEqualsIgnoreCase",
		"ArnEquals", "ArnLike",
		"ForAnyValue:StringEquals",
	}
	for _, op := range restricting {
		assert.True(t, restricts(op), "expected %q to restrict", op)
	}

	widening := []string{
		"StringNotEquals", "StringNotLike", "ArnNotEquals", "ArnNotLike",
		"Null", "NotIpAddress", "DateLessThan", "Bool",
		// true when the request does not have the key
		"StringEqualsIfExists", "ArnLikeIfExists", "ForAllValues:StringLike", "ForAnyValue:StringEqualsIfExists",
	}
	for _, op := range widening {
		assert.False(t, restricts(op), "expected %q not to restrict", op)
	}
}

// TestHasSourceScopingConditionOperators covers the operator gate and the
// widened scoping-key set. Before the gate, a negated operator on a scoping key
// read as "scoped" and the resource reported not-public.
func TestHasSourceScopingConditionOperators(t *testing.T) {
	cond := func(op, key, val string) any {
		return map[string]any{op: map[string]any{key: val}}
	}

	t.Run("restricting operators scope the grant", func(t *testing.T) {
		assert.True(t, hasSourceScopingCondition(cond("StringEquals", "aws:PrincipalOrgID", "o-myorg")))
		assert.True(t, hasSourceScopingCondition(cond("ArnLike", "aws:SourceArn", "arn:aws:sns:us-east-1:1:t")))
		assert.True(t, hasSourceScopingCondition(cond("StringEquals", "aws:SourceAccount", "111111111111")))
		assert.True(t, hasSourceScopingCondition(cond("StringEquals", "aws:SourceOwner", "111111111111")))
	})

	t.Run("newly recognized scoping keys", func(t *testing.T) {
		// the shape AWS's own service-linked KMS grants carry
		assert.True(t, hasSourceScopingCondition(cond("StringEquals", "kms:CallerAccount", "111111111111")))
		assert.True(t, hasSourceScopingCondition(cond("StringEquals", "aws:SourceVpce", "vpce-123")))
		assert.True(t, hasSourceScopingCondition(cond("StringEquals", "aws:PrincipalAccount", "111111111111")))
	})

	t.Run("negated and Null operators do not scope", func(t *testing.T) {
		assert.False(t, hasSourceScopingCondition(cond("StringNotEquals", "aws:PrincipalOrgID", "o-myorg")))
		assert.False(t, hasSourceScopingCondition(cond("ArnNotLike", "aws:SourceArn", "arn:aws:sns:us-east-1:1:t")))
		assert.False(t, hasSourceScopingCondition(cond("Null", "aws:PrincipalOrgID", "true")))
	})

	t.Run("wildcard values and unrelated keys do not scope", func(t *testing.T) {
		assert.False(t, hasSourceScopingCondition(cond("StringEquals", "aws:SourceArn", "*")))
		assert.False(t, hasSourceScopingCondition(cond("StringEquals", "s3:x-amz-acl", "public-read")))
		assert.False(t, hasSourceScopingCondition(nil))
		assert.False(t, hasSourceScopingCondition("not-a-map"))
	})
}

// A caller without credentials has no aws:PrincipalOrgID, and a direct call no
// aws:SourceArn. The IfExists and ForAllValues: forms are true for them, unless
// a Null condition in the same statement requires the key.
func TestHasSourceScopingConditionAbsentKey(t *testing.T) {
	org := map[string]any{"aws:PrincipalOrgID": "o-myorg"}
	tests := []struct {
		name       string
		conditions map[string]any
		want       bool
	}{
		{"IfExists", map[string]any{"StringEqualsIfExists": org}, false},
		{"ForAllValues", map[string]any{"ForAllValues:StringEquals": org}, false},
		{"ForAnyValue", map[string]any{"ForAnyValue:StringEquals": org}, true},
		{"IfExists, key required", map[string]any{
			"StringEqualsIfExists": org,
			"Null":                 map[string]any{"AWS:principalorgid": "false"},
		}, true},
		{"ForAllValues, key required by a list", map[string]any{
			"ForAllValues:StringEquals": org,
			"Null":                      map[string]any{"aws:PrincipalOrgID": []any{"false"}},
		}, true},
		{"IfExists, another key required", map[string]any{
			"StringEqualsIfExists": org,
			"Null":                 map[string]any{"aws:SourceArn": "false"},
		}, false},
		{"IfExists, key must be absent", map[string]any{
			"StringEqualsIfExists": org,
			"Null":                 map[string]any{"aws:PrincipalOrgID": "true"},
		}, false},
		{"IfExists next to a condition that scopes", map[string]any{
			"StringEqualsIfExists": org,
			"StringEquals":         map[string]any{"aws:SourceAccount": "123456789012"},
		}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, hasSourceScopingCondition(tc.conditions))
		})
	}
}

// aws:ResourceOrgID and its siblings describe the owner of the resource, which
// is the same for every caller.
func TestHasSourceScopingConditionResourceOwnerKeys(t *testing.T) {
	assert.False(t, hasSourceScopingCondition(map[string]any{
		"StringEquals": map[string]any{"aws:ResourceOrgID": "o-myorg"},
	}))
}

func TestHasSourceScopingConditionPatterns(t *testing.T) {
	tests := []struct {
		op, key, value string
		want           bool
	}{
		// any account matches
		{"ArnLike", "aws:PrincipalArn", "arn:aws:iam::*:*", false},
		{"ArnEquals", "aws:PrincipalArn", "arn:aws:iam::*:role/admin", false},
		{"StringLike", "aws:PrincipalArn", "arn:aws:iam::*", false},
		{"StringLike", "aws:PrincipalArn", "arn:*", false},
		{"ArnLike", "aws:SourceArn", "arn:aws:*:*:*:*", false},
		{"ArnLike", "aws:SourceArn", "arn:aws:s3:::*", false},
		{"StringLike", "aws:SourceAccount", "????????????", false},
		{"StringLike", "aws:PrincipalOrgID", "o-*", false},
		{"ForAnyValue:StringLike", "aws:PrincipalOrgPaths", "o-*/*", false},
		{"StringLike", "aws:SourceVpce", "vpce-*", false},
		// one account, bucket or organization
		{"ArnLike", "aws:PrincipalArn", "arn:aws:iam::123456789012:*", true},
		{"ArnLike", "aws:SourceArn", "arn:aws:sns:*:123456789012:*", true},
		{"ArnLike", "aws:SourceArn", "arn:aws:s3:::my-bucket", true},
		{"StringLike", "aws:PrincipalArn", "arn:aws:iam::123456789012*", true},
		{"ForAnyValue:StringLike", "aws:PrincipalOrgPaths", "o-myorg/*", true},
		{"StringLike", "aws:PrincipalOrgID", "o-myorg", true},
	}
	for _, tc := range tests {
		t.Run(tc.op+" "+tc.key+" "+tc.value, func(t *testing.T) {
			assert.Equal(t, tc.want, hasSourceScopingCondition(map[string]any{tc.op: map[string]any{tc.key: tc.value}}))
		})
	}
}
