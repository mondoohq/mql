// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sshclient

import (
	"io/fs"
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

// Synthetic: lines that could make ssh -G run a command, in the forms
// OpenSSH accepts, and lines that cannot; no target showed these.
func TestExecLines(t *testing.T) {
	parse := func(text string) *Config {
		files := map[string]string{"/etc/ssh/ssh_config": text}
		cfg, err := Parse("/etc/ssh/ssh_config", "", func(p string) (string, error) { return files[p], nil }, func(p string) ([]string, error) { return []string{p}, nil })
		require.NoError(t, err)
		return cfg
	}

	refuse := []string{
		"Match exec \"touch /tmp/x\"",
		"Match host a EXEC \"test -f /x\"",
		"MATCH !exec true",
		"Match Exec=true",
		"Match=exec true",
		"  match all exec \"true\"",
		"\"Match\" exec true",
		"Match host \"a,b\" exec \"true\"",
		// unterminated quote: the parser cannot read it, so any exec counts
		"Host \"a exec",
		// fails closed: exec anywhere on a Match line counts
		"Match host executor",
	}
	for _, line := range refuse {
		cfg := parse("Host other\n  User x\n" + line + "\n")
		require.Len(t, cfg.ExecLines, 1, line)
		assert.Equal(t, Location{Path: "/etc/ssh/ssh_config", Line: 3}, cfg.ExecLines[0], line)
	}

	allow := []string{
		"# Match exec \"true\"",
		"Host exec",
		"ProxyCommand exec nc %h %p",
		"Match all",
	}
	for _, line := range allow {
		assert.Empty(t, parse(line+"\n").ExecLines, line)
	}

	// A Match exec in an included file counts too.
	files := map[string]string{
		"/etc/ssh/ssh_config":          "Include /etc/ssh/ssh_config.d/*.conf\n",
		"/etc/ssh/ssh_config.d/a.conf": "Match exec true\n",
	}
	cfg, err := Parse("/etc/ssh/ssh_config", "", func(p string) (string, error) { return files[p], nil }, func(p string) ([]string, error) {
		return []string{"/etc/ssh/ssh_config.d/a.conf"}, nil
	})
	require.NoError(t, err)
	assert.Equal(t, []Location{{Path: "/etc/ssh/ssh_config.d/a.conf", Line: 1}}, cfg.ExecLines)
	assert.Equal(t, []string{"/etc/ssh/ssh_config.d"}, cfg.IncludeDirs)
}

// Synthetic: owners and modes of a configuration's files; no target showed
// these.
func TestCheckOnlyWritableBy(t *testing.T) {
	type st struct {
		uid  int64
		mode fs.FileMode
	}
	tree := map[string]st{
		"/":                       {0, fs.ModeDir | 0o755},
		"/etc":                    {0, fs.ModeDir | 0o755},
		"/etc/ssh":                {0, fs.ModeDir | 0o755},
		"/etc/ssh/ssh_config":     {0, 0o644},
		"/etc/ssh/open.conf":      {0, 0o666},
		"/home":                   {0, fs.ModeDir | 0o755},
		"/home/alice":             {1000, fs.ModeDir | 0o750},
		"/home/alice/.ssh":        {1000, fs.ModeDir | 0o700},
		"/home/alice/.ssh/config": {1000, 0o600},
		"/tmp":                    {0, fs.ModeDir | fs.ModeSticky | 0o777},
		"/tmp/ssh_config":         {0, 0o644},
	}
	stat := func(p string) (int64, fs.FileMode, error) {
		e, ok := tree[p]
		if !ok {
			return 0, 0, fs.ErrNotExist
		}
		return e.uid, e.mode, nil
	}

	assert.NoError(t, CheckOnlyWritableBy([]string{"/etc/ssh/ssh_config"}, 0, stat))
	assert.NoError(t, CheckOnlyWritableBy([]string{"/home/alice/.ssh/config"}, 1000, stat), "alice scanning her own configuration")

	err := CheckOnlyWritableBy([]string{"/home/alice/.ssh/config"}, 0, stat)
	require.Error(t, err, "root scanning alice's configuration")
	assert.Contains(t, err.Error(), "uid 1000")

	assert.Error(t, CheckOnlyWritableBy([]string{"/etc/ssh/open.conf"}, 0, stat), "world-writable file")
	assert.Error(t, CheckOnlyWritableBy([]string{"/tmp/ssh_config"}, 0, stat), "world-writable directory, sticky or not")
	assert.Error(t, CheckOnlyWritableBy([]string{"/etc/ssh/missing"}, 0, stat), "a path that cannot be checked")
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
}
