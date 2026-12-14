// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: connection hosts as an inventory would set them; no target is
// needed.
func TestPlatformID(t *testing.T) {
	tests := []struct {
		name     string
		host     string
		expected string
	}{
		{"no host looks up the public address", "", "//platformid.api.mondoo.app/runtime/ipinfo/public-ip"},
		{"blank host looks up the public address", "  ", "//platformid.api.mondoo.app/runtime/ipinfo/public-ip"},
		{"ipv4", "8.8.8.8", "//platformid.api.mondoo.app/runtime/ipinfo/ip/8.8.8.8"},
		{"ipv6 is lower-cased", "2001:DB8::1", "//platformid.api.mondoo.app/runtime/ipinfo/ip/2001:db8::1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, platformID(tt.host))
		})
	}

	assert.NotEqual(t, platformID("8.8.8.8"), platformID("1.1.1.1"))
}
