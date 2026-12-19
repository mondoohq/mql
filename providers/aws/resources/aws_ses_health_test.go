// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func testSesRecommendation(region, id string) *mqlAwsSesRecommendation {
	r := &mqlAwsSesRecommendation{Region: plugin.TValue[string]{Data: region, State: plugin.StateIsSet}}
	r.cacheRecommendationId = id
	return r
}

// Synthetic: an issue's recommendation IDs resolve only within its region,
// in the issue's order, skipping unknown IDs and recommendations without IDs.
func TestSesRecommendationsByIds(t *testing.T) {
	a := testSesRecommendation("us-east-1", "a")
	b := testSesRecommendation("us-east-1", "b")
	otherRegion := testSesRecommendation("eu-west-1", "a")
	noId := testSesRecommendation("us-east-1", "")
	recs := []any{a, b, otherRegion, noId}

	got := sesRecommendationsByIds(recs, "us-east-1", []string{"b", "missing", "a"})
	assert.Equal(t, []any{b, a}, got)

	got = sesRecommendationsByIds(recs, "eu-west-1", []string{"a", "b"})
	assert.Equal(t, []any{otherRegion}, got)

	assert.Empty(t, sesRecommendationsByIds(recs, "us-east-1", nil))
}
