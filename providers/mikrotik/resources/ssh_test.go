// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSshArgs(t *testing.T) {
	row := map[string]string{
		"forwarding-enabled":          "no",
		"always-allow-password-login": "false",
		"host-key-size":               "2048",
		"host-key-type":               "rsa",
		"strong-crypto":               "false",
		"allow-none-crypto":           "false",
	}
	args := sshArgs(row)

	assert.Equal(t, "mikrotik.ssh", args["__id"].Value)
	// the RouterOS default: strong crypto off, which leaves SHA1, CBC, and
	// 1024-bit Diffie-Hellman acceptable
	assert.Equal(t, false, args["strongCrypto"].Value)
	assert.Equal(t, false, args["allowNoneCrypto"].Value)
	assert.Equal(t, int64(2048), args["hostKeySize"].Value)
	assert.Equal(t, "rsa", args["hostKeyType"].Value)
	// forwarding-enabled is an enum on RouterOS, not a flag
	assert.Equal(t, "no", args["forwardingEnabled"].Value)
	// this RouterOS version does not expose cipher selection here
	assert.Nil(t, args["ciphers"].Value)
}

func TestSshArgsHardened(t *testing.T) {
	row := map[string]string{
		"forwarding-enabled":          "both",
		"always-allow-password-login": "yes",
		"host-key-size":               "4096",
		"host-key-type":               "ed25519",
		"strong-crypto":               "yes",
		"allow-none-crypto":           "yes",
		"ciphers":                     "chacha20-poly1305,aes256-gcm,aes128-ctr",
	}
	args := sshArgs(row)

	assert.Equal(t, true, args["strongCrypto"].Value)
	// allow-none-crypto permits an entirely unencrypted session
	assert.Equal(t, true, args["allowNoneCrypto"].Value)
	assert.Equal(t, true, args["alwaysAllowPasswordLogin"].Value)
	assert.Equal(t, "both", args["forwardingEnabled"].Value)
	assert.Equal(t, []any{"chacha20-poly1305", "aes256-gcm", "aes128-ctr"}, args["ciphers"].Value)
	// host-key-size applies only to RSA keys; an ed25519 key is 256 bits
	assert.Equal(t, int64(256), args["hostKeySize"].Value)
}

func TestSshArgsLive(t *testing.T) {
	// Measured: RouterOS 7.23.2 CHR default (testdata/live/ip-ssh.json)
	args := sshArgs(liveRows(t, "ip-ssh.json")[0])

	assert.Equal(t, "rsa", args["hostKeyType"].Value)
	assert.Equal(t, int64(2048), args["hostKeySize"].Value)
	assert.Equal(t, []any{"auto"}, args["ciphers"].Value)
	assert.Equal(t, "none", args["publickeyAuthenticationOptions"].Value)
}

func TestSshArgsPublickeyAuthenticationOptions(t *testing.T) {
	// Measured: RouterOS CHR 7.25.3 arm64, 2026-12-09, after
	// `/ip/ssh/set publickey-authentication-options=...` with each value
	for _, v := range []string{"touch-required", "verify-required"} {
		args := sshArgs(map[string]string{"publickey-authentication-options": v})
		assert.Equal(t, v, args["publickeyAuthenticationOptions"].Value)
	}
}

func TestSshHostKeySize(t *testing.T) {
	// Synthetic: the host-key-type values in the RouterOS ip/ssh reference,
	// each paired with the RSA-only host-key-size the device still reports
	for keyType, want := range map[string]any{
		"rsa":       int64(4096),
		"":          int64(4096),
		"ed25519":   int64(256),
		"secp256r1": int64(256),
		"secp384r1": int64(384),
		"secp521r1": int64(521),
		"unknown":   nil,
	} {
		row := map[string]string{"host-key-size": "4096", "host-key-type": keyType}
		assert.Equal(t, want, sshHostKeySize(row).Value, "host-key-type %q", keyType)
	}
}

func TestSshArgsAbsentMenu(t *testing.T) {
	// nothing may read as a hardened setting when the device reported nothing
	args := sshArgs(map[string]string{})

	assert.Nil(t, args["strongCrypto"].Value)
	assert.Nil(t, args["allowNoneCrypto"].Value)
	assert.Nil(t, args["alwaysAllowPasswordLogin"].Value)
	assert.Nil(t, args["hostKeySize"].Value)
	assert.Nil(t, args["ciphers"].Value)
	// a release without the setting must not read as "none"
	assert.Nil(t, args["publickeyAuthenticationOptions"].Value)
	assert.Equal(t, "", args["hostKeyType"].Value)
}

// TestSshArgsPasswordAuthentication covers releases that replaced
// always-allow-password-login with password-authentication.
func TestSshArgsPasswordAuthentication(t *testing.T) {
	for value, always := range map[string]bool{"yes": true, "yes-if-no-key": false, "no": false} {
		t.Run(value, func(t *testing.T) {
			args := sshArgs(map[string]string{"password-authentication": value, "strong-crypto": "true"})
			assert.Equal(t, value, args["passwordAuthentication"].Value)
			assert.Equal(t, always, args["alwaysAllowPasswordLogin"].Value)
			// the setting no longer exists on these releases
			assert.Nil(t, args["allowNoneCrypto"].Value)
		})
	}

	t.Run("live 7.23.2 row", func(t *testing.T) {
		row := liveRows(t, "ip-ssh.json")[0]
		args := sshArgs(row)
		assert.Equal(t, "yes-if-no-key", args["passwordAuthentication"].Value)
		assert.Equal(t, false, args["alwaysAllowPasswordLogin"].Value)
	})

	t.Run("old flag wins when present", func(t *testing.T) {
		args := sshArgs(map[string]string{"always-allow-password-login": "yes"})
		assert.Equal(t, true, args["alwaysAllowPasswordLogin"].Value)
		assert.Equal(t, "", args["passwordAuthentication"].Value)
	})
}
