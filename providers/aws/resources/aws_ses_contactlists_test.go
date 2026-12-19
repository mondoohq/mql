// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	sesv2_types "github.com/aws/aws-sdk-go-v2/service/sesv2/types"
	"github.com/stretchr/testify/assert"
)

func TestSesFeatureEnabled(t *testing.T) {
	// Synthetic: both documented statuses and the absent value.
	if got := sesFeatureEnabled(sesv2_types.FeatureStatusEnabled); assert.NotNil(t, got) {
		assert.True(t, *got)
	}
	if got := sesFeatureEnabled(sesv2_types.FeatureStatusDisabled); assert.NotNil(t, got) {
		assert.False(t, *got)
	}
	assert.Nil(t, sesFeatureEnabled(""))
}

// Synthetic: attribute types keyed by attribute name.
func TestSesContactAttributeTypes(t *testing.T) {
	got := sesContactAttributeTypes(map[string]sesv2_types.ContactAttributesSchemaDetail{
		"plan":  {Type: sesv2_types.ContactAttributeType("STRING")},
		"seats": {Type: sesv2_types.ContactAttributeType("NUMBER")},
	})
	assert.Equal(t, map[string]any{"plan": "STRING", "seats": "NUMBER"}, got)
	assert.Empty(t, sesContactAttributeTypes(nil))
}

// Synthetic: the ARN format of the SES contact-list resource type.
func TestSesContactListArn(t *testing.T) {
	assert.Equal(t, "arn:aws:ses:us-east-1:123456789012:contact-list/newsletter",
		sesContactListArn("us-east-1", "123456789012", "newsletter"))
}
