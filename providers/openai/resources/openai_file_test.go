// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/openai/openai-go/v4"
	"github.com/stretchr/testify/assert"
)

// Synthetic: expires_at shaped after openai-go v3.109.0 (file.go); no live
// file list was read.
func TestMapFileExpiresAt(t *testing.T) {
	expiring := decodeJSON[openai.FileObject](t, `{"id":"file-1","object":"file","bytes":10,"created_at":1764720000,"filename":"in.jsonl","purpose":"batch","status":"processed","expires_at":1767312000}`)
	assert.Equal(t, int64(1767312000), timeValue(t, mapFile(expiring), "expiresAt").Unix())

	// a file that does not expire has no expiry, not one in 1970
	permanent := decodeJSON[openai.FileObject](t, `{"id":"file-2","object":"file","bytes":10,"created_at":1764720000,"filename":"train.jsonl","purpose":"fine-tune","status":"processed"}`)
	assertNullFields(t, mapFile(permanent), "expiresAt")
}
