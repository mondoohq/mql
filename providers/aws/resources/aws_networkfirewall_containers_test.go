// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	nftypes "github.com/aws/aws-sdk-go-v2/service/networkfirewall/types"
	"github.com/stretchr/testify/assert"
)

// Synthetic: flat filters keep key and value; no target showed this.
func TestNfContainerAttributeFilters(t *testing.T) {
	got := nfContainerAttributeFilters([]nftypes.ContainerAttribute{
		{Key: aws.String("namespace"), Value: aws.String("payments-*")},
	})
	assert.Equal(t, []any{map[string]any{"key": "namespace", "value": "payments-*"}}, got)
	assert.Empty(t, nfContainerAttributeFilters(nil))
}

// Synthetic: an absent negated flag reads false, the API default.
func TestNfContainerAttributeFilterGroups(t *testing.T) {
	got := nfContainerAttributeFilterGroups([]nftypes.ContainerAttributeFilterGroup{
		{AttributeFilters: []nftypes.ContainerAttributePredicate{
			{Key: aws.String("app"), Value: aws.String("web"), Negated: aws.Bool(true)},
			{Key: aws.String("namespace"), Value: aws.String("prod")},
		}},
	})
	assert.Equal(t, []any{map[string]any{"attributeFilters": []any{
		map[string]any{"key": "app", "value": "web", "negated": true},
		map[string]any{"key": "namespace", "value": "prod", "negated": false},
	}}}, got)
}

// Synthetic: reference sets in the shape the rule group's referenceSets
// field stores them.
func TestNfReferenceSetsName(t *testing.T) {
	const assoc = "arn:aws:network-firewall:us-east-1:111122223333:container-association/web"
	sets := []any{
		map[string]any{"name": "PREFIX", "referenceArn": "arn:aws:ec2:us-east-1:111122223333:prefix-list/pl-1"},
		map[string]any{"name": "WEB", "referenceArn": assoc},
	}
	assert.True(t, nfReferenceSetsName(sets, assoc))
	assert.False(t, nfReferenceSetsName(sets, assoc+"-other"))
	assert.False(t, nfReferenceSetsName([]any{map[string]any{"name": "NOARN"}}, assoc))
	assert.False(t, nfReferenceSetsName(sets, ""))
	assert.False(t, nfReferenceSetsName(nil, assoc))
}
