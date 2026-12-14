// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSecureTransportRequired(t *testing.T) {
	val := func(s string) *string { return &s }

	// Synthetic: require_secure_transport is `on` or `off` in the Azure API;
	// no PostgreSQL flexible server was available to measure. A server that
	// reports no value keeps the default, which enforces TLS.
	assert.True(t, secureTransportRequired(nil), "an unreported parameter keeps the default")
	assert.True(t, secureTransportRequired(val("on")))
	assert.True(t, secureTransportRequired(val("ON")))
	assert.False(t, secureTransportRequired(val("off")))
	assert.False(t, secureTransportRequired(val("OFF")))
	assert.False(t, secureTransportRequired(val(" off ")))
}
