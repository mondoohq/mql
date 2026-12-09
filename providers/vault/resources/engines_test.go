// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/vault/connection"
)

// Measured: the options of kv1/ ({}) and kv2/ ({"version":"2"}) on Vault
// 2.2.2, 2026-12-01. Synthetic: an unreadable version.
func TestKVVersion(t *testing.T) {
	assert.Equal(t, int64(1), kvVersion(&connection.Mount{Options: map[string]string{}}))
	assert.Equal(t, int64(2), kvVersion(&connection.Mount{Options: map[string]string{"version": "2"}}))
	assert.Equal(t, int64(1), kvVersion(&connection.Mount{}), "no options at all is version 1")
	assert.Equal(t, int64(1), kvVersion(&connection.Mount{Options: map[string]string{"version": "x"}}))
}

// Synthetic: engines whose names share a prefix.
func TestEngineID(t *testing.T) {
	assert.NotEqual(t, engineID("vault.transit", "transit/", "keys", "a"), engineID("vault.transit", "transit2/", "keys", "a"))
	assert.Equal(t, engineID("vault.kv", "kv/"), engineID("vault.kv", "kv"))
}

// Measured: the creation times of the transit keys app (Unix time) and
// signing (RFC 3339) of Vault 2.2.2, 2026-12-01.
func TestLatestVersionCreatedAt(t *testing.T) {
	decode := func(js string) *connection.TransitKey {
		var k connection.TransitKey
		require.NoError(t, json.Unmarshal([]byte(js), &k))
		return &k
	}

	sym := decode(`{"latest_version":1,"keys":{"1":1796134371}}`)
	assert.Equal(t, time.Unix(1796134371, 0).UTC(), *latestVersionCreatedAt(sym))

	asym := decode(`{"latest_version":1,"keys":{"1":{"creation_time":"2026-12-01T14:12:51.667062963Z","public_key":"x"}}}`)
	want, _ := time.Parse(time.RFC3339Nano, "2026-12-01T14:12:51.667062963Z")
	assert.Equal(t, want, *latestVersionCreatedAt(asym))

	assert.Nil(t, latestVersionCreatedAt(decode(`{"latest_version":2,"keys":{"1":5}}`)), "a version the server did not list is null")
}

// Synthetic: a version without any creation time is null, not the Unix epoch.
func TestVersionCreatedAt(t *testing.T) {
	assert.Nil(t, versionCreatedAt(0, ""))
	assert.Equal(t, time.Unix(10, 0).UTC(), *versionCreatedAt(10, ""))
	assert.Nil(t, versionCreatedAt(0, "yesterday"), "unreadable text is null")
}
