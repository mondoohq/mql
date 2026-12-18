// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Ingest keys and user keys are numbered in separate spaces, so a key ID alone
// can collide across the two types.
//
// Synthetic: a user key and an ingest key sharing an id; no live account showed
// this.
func TestAPIKeyIDSeparatesKeyTypes(t *testing.T) {
	ingest := apiKey{ID: "42", Type: "INGEST", IngestType: "LICENSE"}
	user := apiKey{ID: "42", Type: "USER"}

	assert.NotEqual(t, apiKeyID(ingest), apiKeyID(user))
	assert.Equal(t, "apiKey/INGEST/42", apiKeyID(ingest))
	assert.Equal(t, "apiKey/USER/42", apiKeyID(user))
}
