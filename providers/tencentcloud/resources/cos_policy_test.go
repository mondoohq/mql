// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.mondoo.com/mql/llx"
)

const (
	bucketOwnerUin = "100000000001"
	otherUin       = "200000000002"
	thirdUin       = "300000000003"
)

func bucketPolicyOf(t *testing.T, document string) []bucketStatement {
	t.Helper()
	doc := map[string]any{}
	require.NoError(t, json.Unmarshal([]byte(document), &doc))
	stmts, err := parseBucketStatements(doc)
	require.NoError(t, err)
	return stmts
}

// anyoneWith is a bucket policy with one allow statement for every caller
// under the given condition (a JSON object, or empty for none).
func anyoneWith(condition string) string {
	if condition != "" {
		condition = `,"condition":` + condition
	}
	return `{"statement":[{"effect":"allow","principal":{"qcs":["qcs::cam::anyone:anyone"]},"action":["name/cos:GetObject"]` + condition + `}]}`
}

func TestParseBucketStatementsFromGetPolicy(t *testing.T) {
	// Synthetic: a bucket policy with the capitalised keys of the GetPolicy
	// answer in the tests of cos-go-sdk-v5 v0.7.77, read through the SDK; the
	// condition is the one of the SDK's putPolicy example. No target showed this.
	c := fakeCOS(t, map[string]cosAnswer{
		"policy": {body: `{"version":"2.0","Statement":[
			{"Principal":{"qcs":["qcs::cam::uin/100000000001:uin/100000000011","qcs::cam::uin/200000000002:root"]},
			 "Effect":"allow","Action":["name/cos:GetObject","name/cos:HeadObject"],
			 "Resource":["qcs::cos:ap-guangzhou:uid/1250000000:web-1250000000/*"],
			 "Condition":{"ip_not_equal":{"qcs:ip":["192.0.2.10"]}}},
			{"Principal":{"qcs":["qcs::cam::anyone:anyone"]},"Effect":"Deny","Action":["name/cos:DeleteObject"],
			 "Resource":["qcs::cos:ap-guangzhou:uid/1250000000:web-1250000000/keep/*"]}]}`},
	})
	doc, err := fetchCosPolicy(c)
	require.NoError(t, err)
	stmts, err := parseBucketStatements(doc)
	require.NoError(t, err)
	require.Len(t, stmts, 2)

	assert.Equal(t, "allow", stmts[0].effect)
	assert.Equal(t, []string{"name/cos:GetObject", "name/cos:HeadObject"}, stmts[0].actions)
	assert.Equal(t, []string{"qcs::cos:ap-guangzhou:uid/1250000000:web-1250000000/*"}, stmts[0].resources)
	assert.Equal(t, []string{"qcs::cam::uin/100000000001:uin/100000000011", "qcs::cam::uin/200000000002:root"}, stmts[0].qcs)
	assert.Equal(t, map[string]any{"ip_not_equal": map[string]any{"qcs:ip": []any{"192.0.2.10"}}}, stmts[0].condition)

	assert.Equal(t, "deny", stmts[1].effect)
	assert.Equal(t, []string{"qcs::cos:ap-guangzhou:uid/1250000000:web-1250000000/keep/*"}, stmts[1].resources,
		"each statement keeps its own resources")
	assert.Nil(t, stmts[1].condition)

	dicts := bucketStatementDicts(stmts)
	require.Len(t, dicts, 2)
	first := dicts[0].(map[string]any)
	assert.Equal(t, "allow", first["effect"])
	assert.Equal(t, []any{"name/cos:GetObject", "name/cos:HeadObject"}, first["actions"])
	assert.Equal(t, []any{"qcs::cos:ap-guangzhou:uid/1250000000:web-1250000000/*"}, first["resources"])
	assert.Equal(t, []any{"qcs::cam::uin/100000000001:uin/100000000011", "qcs::cam::uin/200000000002:root"}, first["qcsPrincipals"])
	assert.Equal(t, []any{}, first["servicePrincipals"])
	assert.Equal(t, []any{}, first["federatedPrincipals"])
	assert.Equal(t, map[string]any{"ip_not_equal": map[string]any{"qcs:ip": []any{"192.0.2.10"}}}, first["condition"])
	second := dicts[1].(map[string]any)
	assert.Nil(t, second["condition"], "no condition is null, not an empty dict")
	assert.Equal(t, []any{"qcs::cam::anyone:anyone"}, second["qcsPrincipals"])
}

func TestParseBucketStatementsShapes(t *testing.T) {
	// Synthetic: a policy without statements grants nothing; no target showed this.
	for _, document := range []string{`{"version":"2.0"}`, `{"version":"2.0","statement":[]}`, `{"statement":null}`} {
		assert.Empty(t, bucketPolicyOf(t, document), document)
	}

	// Synthetic: one statement written as an object, its resource as one
	// string, and a statement without a resource; no target showed this.
	stmts := bucketPolicyOf(t, `{"statement":{"effect":"allow","principal":"*","resource":"qcs::cos:ap-guangzhou:uid/1250000000:web-1250000000/*"}}`)
	require.Len(t, stmts, 1)
	assert.Equal(t, []string{"qcs::cos:ap-guangzhou:uid/1250000000:web-1250000000/*"}, stmts[0].resources)
	assert.Equal(t, []string{"*"}, stmts[0].qcs)
	stmts = bucketPolicyOf(t, `{"statement":[{"effect":"allow","principal":{"qcs":["*"]}}]}`)
	require.Len(t, stmts, 1)
	assert.Equal(t, []string{}, stmts[0].resources)

	// Synthetic: statements that cannot be placed are errors, so that no
	// derived field answers from part of a policy; no target showed this.
	for _, document := range []string{
		`{"statement":[{"effect":"allow"}]}`,
		`{"statement":[{"effect":"permit","principal":"*"}]}`,
		`{"statement":[{"effect":"allow","principal":"*","resource":[7]}]}`,
		`{"statement":[{"effect":"allow","principal":"*","resource":{"name":"x"}}]}`,
		`{"statement":"allow"}`,
	} {
		doc := map[string]any{}
		require.NoError(t, json.Unmarshal([]byte(document), &doc))
		_, err := parseBucketStatements(doc)
		assert.ErrorIs(t, err, llx.ErrMalformedData, document)
	}
}

func TestConditionLimitsCallerAddress(t *testing.T) {
	cond := func(document string) map[string]any {
		m := map[string]any{}
		require.NoError(t, json.Unmarshal([]byte(document), &m))
		return m
	}
	// Synthetic: ip_equal on qcs:ip with addresses and ranges; no target showed this.
	assert.True(t, conditionLimitsCallerAddress(cond(`{"ip_equal":{"qcs:ip":["10.0.0.0/8","192.0.2.10"]}}`)))
	assert.True(t, conditionLimitsCallerAddress(cond(`{"ip_equal":{"qcs:ip":"2001:db8::/32"}}`)), "one value as a string")
	assert.True(t, conditionLimitsCallerAddress(cond(`{"IP_Equal":{"QCS:IP":["10.0.0.0/8"]}}`)), "spelling in another case")
	assert.True(t, conditionLimitsCallerAddress(cond(`{"string_equal":{"cos:x-cos-acl":"private"},"ip_equal":{"qcs:ip":["10.0.0.0/8"]}}`)),
		"an unjudged operator beside the address limit")

	// Synthetic: values that leave every address in; no target showed this.
	assert.False(t, conditionLimitsCallerAddress(cond(`{"ip_equal":{"qcs:ip":["0.0.0.0/0"]}}`)))
	assert.False(t, conditionLimitsCallerAddress(cond(`{"ip_equal":{"qcs:ip":["10.0.0.0/8","::/0"]}}`)), "one open range opens the list")
	assert.False(t, conditionLimitsCallerAddress(cond(`{"ip_equal":{"qcs:ip":[]}}`)))
	assert.False(t, conditionLimitsCallerAddress(cond(`{"ip_equal":{"qcs:ip":["not-an-address"]}}`)), "an unreadable value is not judged")
	assert.False(t, conditionLimitsCallerAddress(cond(`{"ip_equal":{"qcs:ip":[7]}}`)))

	// Synthetic: other operators and keys are not judged; ip_not_equal is the
	// operator of the SDK's putPolicy example. No target showed this.
	assert.False(t, conditionLimitsCallerAddress(cond(`{"ip_not_equal":{"qcs:ip":["192.0.2.10"]}}`)))
	assert.False(t, conditionLimitsCallerAddress(cond(`{"ip_equal":{"cos:other":["10.0.0.0/8"]}}`)))
	assert.False(t, conditionLimitsCallerAddress(cond(`{"string_equal":{"qcs:ip":["10.0.0.0/8"]}}`)))
	assert.False(t, conditionLimitsCallerAddress(cond(`{"ip_equal":"qcs:ip"}`)))
	assert.False(t, conditionLimitsCallerAddress(nil))
}

func TestGrantsEveryCaller(t *testing.T) {
	// Synthetic: bucket policies with the anyone principal; no target showed this.
	assert.True(t, grantsEveryCaller(bucketPolicyOf(t, anyoneWith(""))))
	assert.True(t, grantsEveryCaller(bucketPolicyOf(t, `{"statement":[{"effect":"Allow","principal":"*"}]}`)))
	assert.True(t, grantsEveryCaller(bucketPolicyOf(t, anyoneWith(`{"ip_not_equal":{"qcs:ip":["192.0.2.10"]}}`))),
		"a condition that is not judged does not close the statement")
	assert.True(t, grantsEveryCaller(bucketPolicyOf(t, anyoneWith(`{"ip_equal":{"qcs:ip":["0.0.0.0/0"]}}`))))
	assert.False(t, grantsEveryCaller(bucketPolicyOf(t, anyoneWith(`{"ip_equal":{"qcs:ip":["10.0.0.0/8"]}}`))))

	// Synthetic: a deny for everyone, a named principal, and no statement; no target showed this.
	assert.False(t, grantsEveryCaller(bucketPolicyOf(t, `{"statement":[{"effect":"deny","principal":{"qcs":["qcs::cam::anyone:anyone"]}}]}`)))
	assert.False(t, grantsEveryCaller(bucketPolicyOf(t, `{"statement":[{"effect":"allow","principal":{"qcs":["qcs::cam::uin/200000000002:root"]}}]}`)))
	assert.False(t, grantsEveryCaller(bucketPolicyOf(t, `{"version":"2.0"}`)))

	// Synthetic: the open statement is the second one; no target showed this.
	assert.True(t, grantsEveryCaller(bucketPolicyOf(t, `{"statement":[
		{"effect":"allow","principal":{"qcs":["qcs::cam::anyone:anyone"]},"condition":{"ip_equal":{"qcs:ip":["10.0.0.0/8"]}}},
		{"effect":"allow","principal":{"qcs":["qcs::cam::uin/100000000001:root","*"]}}]}`)))
}

func TestExternalAccountUins(t *testing.T) {
	// Synthetic: principals of the owner, of two other accounts (one named
	// twice), the anyone principal and a denied account; no target showed this.
	stmts := bucketPolicyOf(t, `{"statement":[
		{"effect":"allow","principal":{"qcs":["qcs::cam::uin/300000000003:uin/300000000033","qcs::cam::uin/100000000001:uin/100000000011"]}},
		{"effect":"allow","principal":{"qcs":["qcs::cam::uin/200000000002:root","qcs::cam::uin/300000000003:root","qcs::cam::anyone:anyone"]},
		 "condition":{"ip_equal":{"qcs:ip":["10.0.0.0/8"]}}},
		{"effect":"deny","principal":{"qcs":["qcs::cam::uin/400000000004:root"]}},
		{"effect":"allow","principal":{"service":["qcs::cam::uin/500000000005:root"]}}]}`)
	uins, ok := externalAccountUins(stmts, bucketOwnerUin)
	require.True(t, ok)
	assert.Equal(t, []string{otherUin, thirdUin}, uins, "sorted, each once, without the owner, the denied and the service principal")

	// Synthetic: only the owner is named; no target showed this.
	uins, ok = externalAccountUins(bucketPolicyOf(t, `{"statement":[{"effect":"allow","principal":{"qcs":["qcs::cam::uin/100000000001:root"]}}]}`), bucketOwnerUin)
	require.True(t, ok)
	assert.Equal(t, []string{}, uins)

	// Synthetic: an unknown owner; every account would read as external.
	uins, ok = externalAccountUins(stmts, "")
	assert.False(t, ok)
	assert.Nil(t, uins)
}

func bucketWithPolicy(t *testing.T, document string) *mqlTencentcloudCosBucket {
	t.Helper()
	r := &mqlTencentcloudCosBucket{}
	r.policyDone = true
	if document != "" {
		r.policyDoc = map[string]any{}
		require.NoError(t, json.Unmarshal([]byte(document), &r.policyDoc))
	}
	return r
}

func TestBucketPolicyFields(t *testing.T) {
	// Synthetic: a bucket without a policy. Every derived field is null, and
	// the predicate is not false.
	r := bucketWithPolicy(t, "")
	wildcard, err := r.hasWildcardPolicy()
	require.NoError(t, err)
	assert.False(t, wildcard)
	assert.True(t, r.HasWildcardPolicy.IsNull(), "no policy is unknown, not false")
	statements, err := r.policyStatements()
	require.NoError(t, err)
	assert.Nil(t, statements)
	assert.True(t, r.PolicyStatements.IsNull())
	external, err := r.externalAccountPrincipals()
	require.NoError(t, err)
	assert.Nil(t, external)
	assert.True(t, r.ExternalAccountPrincipals.IsNull())

	// Synthetic: a policy that opens the bucket to every caller.
	r = bucketWithPolicy(t, anyoneWith(""))
	wildcard, err = r.hasWildcardPolicy()
	require.NoError(t, err)
	assert.True(t, wildcard)
	assert.False(t, r.HasWildcardPolicy.IsNull())
	statements, err = r.policyStatements()
	require.NoError(t, err)
	require.Len(t, statements, 1)
	assert.Equal(t, []any{"name/cos:GetObject"}, statements[0].(map[string]any)["actions"])

	// Synthetic: a policy without statements answers, it is not null.
	r = bucketWithPolicy(t, `{"version":"2.0"}`)
	wildcard, err = r.hasWildcardPolicy()
	require.NoError(t, err)
	assert.False(t, wildcard)
	assert.False(t, r.HasWildcardPolicy.IsNull())
	statements, err = r.policyStatements()
	require.NoError(t, err)
	assert.Equal(t, []any{}, statements)

	// Synthetic: a statement without a principal fails every derived field.
	r = bucketWithPolicy(t, `{"statement":[{"effect":"allow","action":["name/cos:GetObject"]}]}`)
	_, err = r.hasWildcardPolicy()
	assert.ErrorIs(t, err, llx.ErrMalformedData)
	_, err = r.policyStatements()
	assert.ErrorIs(t, err, llx.ErrMalformedData)
	_, err = r.externalAccountPrincipals()
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}
