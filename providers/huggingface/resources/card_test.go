// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCardLicense(t *testing.T) {
	// Measured: cardData of openai-community/gpt2, 2026-12-03.
	assert.Equal(t, "mit", cardLicense(map[string]any{"language": "en", "license": "mit"}))
	// Measured: cardData of the openai/gsm8k dataset, 2026-12-03. Printing the
	// list with %v gave "[mit]".
	assert.Equal(t, "mit", cardLicense(map[string]any{"license": []any{"mit"}}))
	// Synthetic: a dual-licensed card, an absent license, and no card at all.
	assert.Equal(t, "apache-2.0, mit", cardLicense(map[string]any{"license": []any{"apache-2.0", "mit"}}))
	assert.Equal(t, "", cardLicense(map[string]any{"language": "en"}))
	assert.Equal(t, "", cardLicense(nil))
}
