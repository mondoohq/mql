// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDocumentaiEndpoint(t *testing.T) {
	// Synthetic: the two processing locations.
	ep, err := documentaiEndpoint("us")
	require.NoError(t, err)
	assert.Equal(t, "us-documentai.googleapis.com:443", ep)
	ep, err = documentaiEndpoint("eu")
	require.NoError(t, err)
	assert.Equal(t, "eu-documentai.googleapis.com:443", ep)

	// Synthetic: a location parsed from a crafted processor name must never
	// reach the host name.
	for _, l := range []string{"", "evil.com/x", "EU", "eu.attacker", "eu:8443"} {
		ep, err := documentaiEndpoint(l)
		assert.Error(t, err, l)
		assert.Empty(t, ep, l)
	}
	_, err = documentaiEndpoint(documentaiLocationFromName("projects/p/locations/evil.com/x/processors/1"))
	assert.Error(t, err)
}
