// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sshclient

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// Measured: Debian 13, OpenSSH 10.0p2, 2026-12-09, part of what
// `ssh -G -F /etc/ssh/ssh_config mql-effective-config.invalid` printed.
const debian13SshG = `user root
hostname mql-effective-config.invalid
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256
identityfile ~/.ssh/id_rsa
identityfile ~/.ssh/id_ecdsa
identityfile ~/.ssh/id_ed25519
`

func TestParseEffective(t *testing.T) {
	params := ParseEffective(debian13SshG)
	assert.Equal(t, "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256", params["kexalgorithms"])
	assert.Equal(t, "mql-effective-config.invalid", params["hostname"])
	// A keyword printed once per value keeps every value.
	assert.Equal(t, "~/.ssh/id_rsa,~/.ssh/id_ecdsa,~/.ssh/id_ed25519", params["identityfile"])

	// Synthetic: Windows line endings; no target showed this.
	assert.Equal(t, "aes256-ctr", ParseEffective("Ciphers aes256-ctr\r\n")["ciphers"])
}

func TestFilesRead(t *testing.T) {
	// Measured: macOS 27.2, OpenSSH 10.5p1, 2026-12-09, the stderr of
	// `ssh -G -v -F /etc/ssh/ssh_config mql-effective-config.invalid`.
	macos := `debug1: OpenSSH_10.5p1, LibreSSL 3.3.6
debug1: Reading configuration data /etc/ssh/ssh_config
debug1: Reading configuration data /etc/ssh/ssh_config.d/100-macos.conf
debug1: /etc/ssh/ssh_config.d/100-macos.conf line 1: Applying options for *
debug1: Reading configuration data /etc/ssh/crypto.conf
Pseudo-terminal will not be allocated because stdin is not a terminal.
`
	assert.Equal(t, []string{
		"/etc/ssh/ssh_config",
		"/etc/ssh/ssh_config.d/100-macos.conf",
		"/etc/ssh/crypto.conf",
	}, FilesRead(macos))

	// Measured: Debian 13, OpenSSH 10.0p2, 2026-12-09, `ssh -G -v -F none`.
	assert.Empty(t, FilesRead("debug1: OpenSSH_10.0p2 Debian-7+deb13u4, OpenSSL 3.5.9 29 Sep 2026\nPseudo-terminal will not be allocated because stdin is not a terminal.\n"))

	// Synthetic: a second pass over the configuration (Match final) reads
	// the files again; no target showed this.
	assert.Equal(t, []string{"/etc/ssh/ssh_config"}, FilesRead("debug1: Reading configuration data /etc/ssh/ssh_config\ndebug1: Reading configuration data /etc/ssh/ssh_config\n"))
}

func TestSameFiles(t *testing.T) {
	// Measured: Debian 13, OpenSSH 10.0p2, 2026-12-09. alice's
	// ~/.ssh/config has `Include config.d/*`; run as root, ssh -G resolved
	// it against /root/.ssh and read only the configuration itself.
	parsed := []string{"/home/alice/.ssh/config", "/home/alice/.ssh/config.d/a.conf"}
	onlyRead, onlyParsed := SameFiles(parsed, []string{"/home/alice/.ssh/config"}, false)
	assert.Empty(t, onlyRead)
	assert.Equal(t, []string{"/home/alice/.ssh/config.d/a.conf"}, onlyParsed)

	// Measured: the same, run as alice.
	onlyRead, onlyParsed = SameFiles(parsed, []string{"/home/alice/.ssh/config", "/home/alice/.ssh/config.d/a.conf"}, false)
	assert.Empty(t, onlyRead)
	assert.Empty(t, onlyParsed)

	// Synthetic: ssh read a file the configuration does not include.
	onlyRead, _ = SameFiles([]string{"/etc/ssh/ssh_config"}, []string{"/etc/ssh/ssh_config", "/root/.ssh/extra"}, false)
	assert.Equal(t, []string{"/root/.ssh/extra"}, onlyRead)

	// Synthetic: Windows paths differ only in case and slashes; no target
	// showed this.
	onlyRead, onlyParsed = SameFiles([]string{`C:\ProgramData\ssh\ssh_config`}, []string{`c:/programdata/ssh/ssh_config`}, true)
	assert.Empty(t, onlyRead)
	assert.Empty(t, onlyParsed)
	_, onlyParsed = SameFiles([]string{"/etc/ssh/SSH_config"}, []string{"/etc/ssh/ssh_config"}, false)
	assert.Equal(t, []string{"/etc/ssh/SSH_config"}, onlyParsed, "unix paths are case-sensitive")
}

// Synthetic: Match blocks with and without exec; no target showed this.
func TestMatchExecBlock(t *testing.T) {
	parse := func(text string) *Config {
		files := map[string]string{"/etc/ssh/ssh_config": text}
		cfg, err := Parse("/etc/ssh/ssh_config", "", func(p string) (string, error) { return files[p], nil }, func(p string) ([]string, error) { return []string{p}, nil })
		require.NoError(t, err)
		return cfg
	}

	b, ok := parse("Host exec\n  User x\nMatch host a\n  User y\nMatch host b EXEC \"test -f /x\"\n  User z\n").MatchExecBlock()
	require.True(t, ok)
	assert.Equal(t, 5, b.Line)

	_, ok = parse("Match host a !exec \"true\"\n").MatchExecBlock()
	assert.True(t, ok)

	_, ok = parse("Host exec\nMatch host executor\nMatch all\n").MatchExecBlock()
	assert.False(t, ok, "a Host pattern or host name named exec is not an exec criterion")
}

func TestEffectiveCommand(t *testing.T) {
	cmd, err := EffectiveCommand("/home/a b/.ssh/config", false, shared.ShellEscape)
	require.NoError(t, err)
	assert.Equal(t, "ssh -G -v -F '/home/a b/.ssh/config' mql-effective-config.invalid", cmd)

	cmd, err = EffectiveCommand("", false, shared.ShellEscape)
	require.NoError(t, err)
	assert.Equal(t, "ssh -G -v -F none mql-effective-config.invalid", cmd)

	cmd, err = EffectiveCommand(`C:\ProgramData\ssh\ssh_config`, true, shared.ShellEscape)
	require.NoError(t, err)
	assert.Equal(t, `ssh -G -v -F "C:\ProgramData\ssh\ssh_config" mql-effective-config.invalid`, cmd)

	_, err = EffectiveCommand(`C:\Users\%USERNAME%\.ssh\config`, true, shared.ShellEscape)
	assert.Error(t, err)

	// Synthetic: PowerShell ends a double-quoted string at a typographic
	// double quote, and cmd.exe ends the command at a line break.
	for _, c := range []string{"\u201c", "\u201d", "\u201e", "\r", "\n"} {
		_, err = EffectiveCommand("C:\\ssh\\my"+c+"config", true, shared.ShellEscape)
		assert.Error(t, err, "%q", c)
	}
}
