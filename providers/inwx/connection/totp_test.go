// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: the SHA-1 test vectors of RFC 6238 Appendix B
// (https://www.rfc-editor.org/rfc/rfc6238#appendix-B), secret
// "12345678901234567890" in base32, cut to the 6 digits authenticator apps
// use; no INWX account showed this.
// rfc6238Seed is the RFC 6238 Appendix B SHA-1 seed, the ASCII string
// "12345678901234567890", in the base32 form authenticator apps take.
func rfc6238Seed() string {
	return base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
}

func TestTOTP(t *testing.T) {
	secret := rfc6238Seed()
	vectors := map[int64]string{
		59:          "287082", // 94287082
		1111111109:  "081804", // 07081804
		1111111111:  "050471", // 14050471
		1234567890:  "005924", // 89005924
		2000000000:  "279037", // 69279037
		20000000000: "353130", // 65353130
	}
	for unix, want := range vectors {
		got, err := TOTP(secret, time.Unix(unix, 0))
		require.NoError(t, err)
		assert.Equal(t, want, got, "t=%d", unix)
	}
}

func TestTOTPSecretForms(t *testing.T) {
	at := time.Unix(59, 0)
	// Synthetic: authenticator apps show the secret in lower-case groups and
	// some add padding; no INWX account showed this.
	seed := rfc6238Seed()
	var groups []string
	for i := 0; i < len(seed); i += 4 {
		groups = append(groups, seed[i:i+4])
	}
	for _, s := range []string{
		strings.ToLower(strings.Join(groups, " ")),
		seed + "====",
		strings.Join(groups, "-"),
	} {
		got, err := TOTP(s, at)
		require.NoError(t, err, s)
		assert.Equal(t, "287082", got, s)
	}

	_, err := TOTP("not base32 !", at)
	require.Error(t, err)
	_, err = TOTP("  ", at)
	require.Error(t, err)
}
