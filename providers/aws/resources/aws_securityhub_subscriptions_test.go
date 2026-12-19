// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	shtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
	"github.com/stretchr/testify/assert"
)

func TestParseSecurityHubTime(t *testing.T) {
	// Synthetic: absent and empty timestamps read null, not year 1.
	assert.Nil(t, parseSecurityHubTime(nil))
	assert.Nil(t, parseSecurityHubTime(aws.String("")))
	// Synthetic: a malformed timestamp reads null.
	assert.Nil(t, parseSecurityHubTime(aws.String("yesterday")))

	// Synthetic: RFC 3339 with and without fractional seconds.
	got := parseSecurityHubTime(aws.String("2025-06-17T12:34:56.789Z"))
	if assert.NotNil(t, got) {
		assert.Equal(t, time.Date(2025, 6, 17, 12, 34, 56, 789000000, time.UTC), got.UTC())
	}
	got = parseSecurityHubTime(aws.String("2025-06-17T12:34:56Z"))
	if assert.NotNil(t, got) {
		assert.Equal(t, time.Date(2025, 6, 17, 12, 34, 56, 0, time.UTC), got.UTC())
	}
}

// Synthetic: feature names are not documented as a closed set; a feature
// without a status is left out.
func TestSecurityHubFeatureStatuses(t *testing.T) {
	got := securityHubFeatureStatuses(map[string]shtypes.FeatureDetail{
		"ThreatAnalytics": {FeatureStatus: shtypes.FeatureStatusEnabled},
		"Exposure":        {FeatureStatus: shtypes.FeatureStatusDisabled},
		"Unknown":         {},
	})
	assert.Equal(t, map[string]any{"ThreatAnalytics": "ENABLED", "Exposure": "DISABLED"}, got)
	assert.Empty(t, securityHubFeatureStatuses(nil))
}
