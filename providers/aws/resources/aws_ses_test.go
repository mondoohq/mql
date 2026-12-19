// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sesv2"
	sesv2_types "github.com/aws/aws-sdk-go-v2/service/sesv2/types"
	"github.com/stretchr/testify/assert"
)

// Synthetic: contact list options as GetConfigurationSet documents them.
func TestSesContactListOptions(t *testing.T) {
	list, topic := sesContactListOptions(nil)
	assert.Nil(t, list)
	assert.Nil(t, topic)

	list, topic = sesContactListOptions(&sesv2_types.ContactListOptionsMemberNoContactListOptions{})
	assert.Nil(t, list)
	assert.Nil(t, topic)

	list, topic = sesContactListOptions(&sesv2_types.ContactListOptionsMemberListManagementOptions{
		Value: sesv2_types.ConfigurationSetListManagementOptions{ContactListName: aws.String("newsletter"), TopicName: aws.String("")},
	})
	if assert.NotNil(t, list) {
		assert.Equal(t, "newsletter", *list)
	}
	assert.Nil(t, topic, "an empty topic name reads as no topic")

	list, topic = sesContactListOptions(&sesv2_types.ContactListOptionsMemberListManagementOptions{
		Value: sesv2_types.ConfigurationSetListManagementOptions{ContactListName: aws.String("newsletter"), TopicName: aws.String("weekly")},
	})
	if assert.NotNil(t, list) && assert.NotNil(t, topic) {
		assert.Equal(t, "newsletter", *list)
		assert.Equal(t, "weekly", *topic)
	}
}

// Synthetic: VDM attributes as GetAccount documents them.
func TestSesVdmRecommendationActionMode(t *testing.T) {
	assert.Empty(t, sesVdmRecommendationActionMode(nil))
	assert.Empty(t, sesVdmRecommendationActionMode(&sesv2.GetAccountOutput{}))
	assert.Empty(t, sesVdmRecommendationActionMode(&sesv2.GetAccountOutput{VdmAttributes: &sesv2_types.VdmAttributes{}}))
	assert.Equal(t, "AUTO", sesVdmRecommendationActionMode(&sesv2.GetAccountOutput{VdmAttributes: &sesv2_types.VdmAttributes{
		GuardianAttributes: &sesv2_types.GuardianAttributes{ActionMode: sesv2_types.RecommendationActionModeAuto},
	}}))
}
