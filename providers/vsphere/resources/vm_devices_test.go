// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: key and provider IDs chosen by hand; no vSphere target was available.
func TestEncryptionKeyResourceId(t *testing.T) {
	assert.Equal(t, "kms-a/k1", encryptionKeyResourceId("k1", "kms-a"))
	assert.Equal(t, "k1", encryptionKeyResourceId("k1", ""))
	// The same key ID under two providers must not share a cache entry.
	assert.NotEqual(t, encryptionKeyResourceId("k1", "kms-a"), encryptionKeyResourceId("k1", "kms-b"))
}
