// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	cf_types "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDedupeTypeSummaries(t *testing.T) {
	// Synthetic: the same extension listed twice and one entry without an ARN; no target showed this.
	a := "arn:aws:cloudformation:us-east-1:123456789012:type/resource/MyOrg-Storage-Bucket"
	b := "arn:aws:cloudformation:us-east-1:123456789012:type/module/MyOrg-Network-Vpc-MODULE"
	got := dedupeTypeSummaries([]cf_types.TypeSummary{
		{TypeArn: aws.String(a), Description: aws.String("first")},
		{TypeArn: nil},
		{TypeArn: aws.String(b)},
		{TypeArn: aws.String(a), Description: aws.String("second")},
	})
	require.Len(t, got, 2)
	assert.Equal(t, a, aws.ToString(got[0].TypeArn))
	assert.Equal(t, "first", aws.ToString(got[0].Description))
	assert.Equal(t, b, aws.ToString(got[1].TypeArn))
}

func TestIsPrivateResourceType(t *testing.T) {
	// Synthetic: a registered resource type carries a default version; no target showed this.
	assert.True(t, isPrivateResourceType(cf_types.TypeSummary{Type: cf_types.RegistryTypeResource, DefaultVersionId: aws.String("00000001")}))
	// Synthetic: an activated public resource type, and private modules and hooks, have no type policy; no target showed this.
	assert.False(t, isPrivateResourceType(cf_types.TypeSummary{Type: cf_types.RegistryTypeResource, PublisherId: aws.String("abc123")}))
	assert.False(t, isPrivateResourceType(cf_types.TypeSummary{Type: cf_types.RegistryTypeModule, DefaultVersionId: aws.String("00000001")}))
	assert.False(t, isPrivateResourceType(cf_types.TypeSummary{Type: cf_types.RegistryTypeHook, DefaultVersionId: aws.String("00000001")}))
}

func TestParseTypePolicyDocument(t *testing.T) {
	// Synthetic: a policy sharing a type with the whole organization, in the shape PutTypePolicy documents; no target showed this.
	doc := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"cloudformation:DescribeType",` +
		`"Resource":"arn:aws:cloudformation:us-east-1:123456789012:type/resource/MyOrg-Storage-Bucket",` +
		`"Condition":{"StringEquals":{"aws:PrincipalOrgID":"o-abc123"}}}]}`
	got, err := parseTypePolicyDocument(doc)
	require.NoError(t, err)
	assert.Equal(t, "2012-10-17", got["Version"])
	stmts, ok := got["Statement"].([]any)
	require.True(t, ok)
	require.Len(t, stmts, 1)
	assert.Equal(t, "*", stmts[0].(map[string]any)["Principal"])

	// Synthetic: an empty document means no policy; no target showed this.
	got, err = parseTypePolicyDocument("  ")
	require.NoError(t, err)
	assert.Nil(t, got)

	// Synthetic: a document that is not JSON; no target showed this.
	_, err = parseTypePolicyDocument("{not json")
	assert.Error(t, err)
}
