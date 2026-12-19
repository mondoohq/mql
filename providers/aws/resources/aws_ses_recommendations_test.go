// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	sesv2_types "github.com/aws/aws-sdk-go-v2/service/sesv2/types"
	"github.com/stretchr/testify/assert"
)

func TestSesRecommendationId(t *testing.T) {
	// Synthetic: a recommendation with an ID is keyed by region and ID.
	assert.Equal(t, "aws.ses.recommendation/us-east-1/rec-1",
		sesRecommendationId("us-east-1", sesv2_types.Recommendation{RecommendationId: aws.String("rec-1")}))
	// Synthetic: the same ID in two regions gives two keys.
	assert.NotEqual(t,
		sesRecommendationId("us-east-1", sesv2_types.Recommendation{RecommendationId: aws.String("rec-1")}),
		sesRecommendationId("eu-west-1", sesv2_types.Recommendation{RecommendationId: aws.String("rec-1")}))

	// Synthetic: without an ID, two recommendations for the same identity
	// that differ in type must not share a key.
	created := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	dkim := sesv2_types.Recommendation{
		Type: sesv2_types.RecommendationTypeDkim, ResourceArn: aws.String("arn:aws:ses:us-east-1:111122223333:identity/example.com"),
		CreatedTimestamp: &created,
	}
	dmarc := dkim
	dmarc.Type = sesv2_types.RecommendationTypeDmarc
	assert.NotEqual(t, sesRecommendationId("us-east-1", dkim), sesRecommendationId("us-east-1", dmarc))
}

func TestSesIdentityArnFrom(t *testing.T) {
	// Synthetic: the ARN form SES documents for a recommendation's resource.
	assert.Equal(t, "arn:aws:ses:us-east-1:123456789012:identity/example.com",
		sesIdentityArnFrom("arn:aws:ses:us-east-1:123456789012:identity/example.com"))
	// Synthetic: other SES resources and absent values resolve no identity.
	assert.Empty(t, sesIdentityArnFrom("arn:aws:ses:us-east-1:123456789012:configuration-set/x"))
	assert.Empty(t, sesIdentityArnFrom(""))
	assert.Empty(t, sesIdentityArnFrom("identity/example.com"))
}
