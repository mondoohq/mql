// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/arista/resources/eos"
)

// sshSettingsWithSshd returns an sshSettings resource whose sshd_config read
// has already happened, with the given result, so no device is asked.
func sshSettingsWithSshd(runningConfig, sshdConf string, ok bool) *mqlAristaEosSshSettings {
	r := &mqlAristaEosSshSettings{}
	r.parsed = eos.ParseSshSettings(runningConfig)
	r.sshdOnce.Do(func() { r.sshdConf, r.sshdOk = sshdConf, ok })
	return r
}

// Measured: cEOS 4.33.8M, from issue #12622, with the `hostkey server` line
// EOS 4.33 renders by default.
const fipsSshBlock = `management ssh
   key-exchange curve25519-sha256@libssh.org ecdh-sha2-nistp521 ecdh-sha2-nistp384 ecdh-sha2-nistp256
   hostkey server ecdsa-nistp521 ed25519 rsa
   fips restrictions
!
`

func TestSshSettingsAlgorithmsReadSshdConfig(t *testing.T) {
	// Measured: cEOS 4.33.8M, from issue #12622.
	r := sshSettingsWithSshd(fipsSshBlock, `KexAlgorithms ecdh-sha2-nistp521,ecdh-sha2-nistp384,ecdh-sha2-nistp256
HostKey /persist/secure/ssh_host_rsa_key
HostKey /persist/secure/ssh_host_ecdsa_key
`, true)

	kex, err := r.keyExchange()
	assert.NoError(t, err)
	assert.Equal(t, []any{"ecdh-sha2-nistp521", "ecdh-sha2-nistp384", "ecdh-sha2-nistp256"}, kex)

	hostkeys, err := r.hostkeyAlgorithms()
	assert.NoError(t, err)
	assert.Equal(t, []any{"ecdsa-nistp521", "rsa"}, hostkeys)
}

func TestSshSettingsAlgorithmsUnreadableSshdConfig(t *testing.T) {
	// Synthetic: command authorization denies `bash`; no target showed this.
	r := sshSettingsWithSshd(fipsSshBlock, "", false)

	kex, err := r.keyExchange()
	assert.NoError(t, err)
	assert.Equal(t, []any{"curve25519-sha256@libssh.org", "ecdh-sha2-nistp521", "ecdh-sha2-nistp384", "ecdh-sha2-nistp256"}, kex)

	hostkeys, err := r.hostkeyAlgorithms()
	assert.NoError(t, err)
	assert.Equal(t, []any{"ecdsa-nistp521", "ed25519", "rsa"}, hostkeys)

	interval, err := r.clientAliveInterval()
	assert.NoError(t, err)
	assert.Equal(t, int64(eos.DefaultSshClientAliveInterval), interval)
}

func TestSshSettingsCiphersAndMacsReadSshdConfig(t *testing.T) {
	// Synthetic: FIPS restrictions drop chacha20 and umac from the configured
	// lists; no target showed this.
	r := sshSettingsWithSshd(`management ssh
   cipher chacha20-poly1305@openssh.com aes256-gcm@openssh.com
   mac umac-128-etm@openssh.com hmac-sha2-512-etm@openssh.com
   fips restrictions
!
`, "Ciphers aes256-gcm@openssh.com\nMACs hmac-sha2-512-etm@openssh.com\nClientAliveInterval 90\n", true)

	ciphers, err := r.ciphers()
	assert.NoError(t, err)
	assert.Equal(t, []any{"aes256-gcm@openssh.com"}, ciphers)

	macs, err := r.macs()
	assert.NoError(t, err)
	assert.Equal(t, []any{"hmac-sha2-512-etm@openssh.com"}, macs)

	// The same single read also feeds the client-alive fields.
	interval, err := r.clientAliveInterval()
	assert.NoError(t, err)
	assert.Equal(t, int64(90), interval)
}
