// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGuardianFactorsEnabled(t *testing.T) {
	// Synthetic: factor list with mixed states; no target showed this.
	var factors []*management.GuardianFactor
	require.NoError(t, json.Unmarshal([]byte(`[
		{"name": "otp", "enabled": true},
		{"name": "sms", "enabled": false},
		{"name": "webauthn-roaming", "enabled": true},
		{"enabled": true}
	]`), &factors))
	got := guardianFactorsEnabled(factors)
	assert.True(t, got["otp"])
	assert.False(t, got["sms"])
	assert.True(t, got["webauthn-roaming"])
	// A factor the API did not return reads false, never null.
	assert.False(t, got["duo"])
	assert.Len(t, got, 3)
}

func TestGuardianPolicy(t *testing.T) {
	// Synthetic: the policy list shapes the API returns.
	assert.Equal(t, "never", guardianPolicy(nil))
	assert.Equal(t, "all-applications", guardianPolicy([]management.MfaPolicyEnum{"all-applications"}))
	assert.Equal(t, "confidence-score", guardianPolicy([]management.MfaPolicyEnum{"confidence-score"}))
	assert.Equal(t, "never", guardianPolicy([]management.MfaPolicyEnum{"something-new"}))
}
