// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAcceptedGroups(t *testing.T) {
	t.Run("accepted groups sorted by name", func(t *testing.T) {
		// Measured: the groups of cloudflare.com:443 on 2026-12-03, each
		// accepted group confirmed with openssl s_client 3.5.10 except
		// X25519Kyber768Draft00, which OpenSSL cannot offer.
		params := map[string]any{"groups": map[string]any{
			"x25519":                true,
			"X25519MLKEM768":        true,
			"secp256r1":             true,
			"X25519Kyber768Draft00": true,
			"x448":                  false,
			"SecP256r1MLKEM768":     false,
		}}
		assert.Equal(t,
			[]any{"X25519Kyber768Draft00", "X25519MLKEM768", "secp256r1", "x25519"},
			acceptedGroups(params))
	})

	t.Run("no groups probed", func(t *testing.T) {
		// Synthetic: an endpoint without TLS 1.3 has no groups entry.
		assert.Equal(t, []any{}, acceptedGroups(map[string]any{}))
	})
}
