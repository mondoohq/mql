// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

// sles161SshFiles are the ssh client files of a SLES 16.1 host, read from
// sshclient/testdata/sles161.
func sles161SshFiles(t *testing.T) map[string]*mock.MockFileData {
	t.Helper()
	files := map[string]*mock.MockFileData{}
	for _, p := range []string{
		"/usr/etc/ssh/ssh_config",
		"/usr/etc/ssh/ssh_config.d/50-suse.conf",
		"/etc/ssh/ssh_config.d/50-mqltest.conf",
		"/etc/crypto-policies/back-ends/openssh.config",
	} {
		b, err := os.ReadFile(filepath.Join("sshclient", "testdata", "sles161", p))
		require.NoError(t, err)
		files[p] = &mock.MockFileData{Path: p, Content: string(b)}
	}
	for _, dir := range []string{"/etc/ssh/ssh_config.d", "/usr/etc/ssh/ssh_config.d"} {
		files[dir] = &mock.MockFileData{Path: dir, StatData: mock.FileInfo{Mode: os.ModeDir | 0o755, IsDir: true}}
	}
	return files
}

// Measured: SLES 16.1, OpenSSH 10.3p1, 2026-12-05. There is no
// /etc/ssh/ssh_config; `ssh -G bastion` printed `forwardagent no` from the
// drop-in the vendor file /usr/etc/ssh/ssh_config includes.
func TestSshConfigSuseVendorDefault(t *testing.T) {
	runtime := sshdMockRuntime(t, slesPlatform, nil, sles161SshFiles(t))
	raw, err := CreateResource(runtime, ResourceSshConfig, nil)
	require.NoError(t, err)
	config := raw.(*mqlSshConfig)

	file := config.GetFile()
	require.NoError(t, file.Error)
	assert.Equal(t, "/usr/etc/ssh/ssh_config", file.Data.Path.Data)

	params := config.GetParams()
	require.NoError(t, params.Error)
	assert.Equal(t, "no", params.Data["forwardagent"])

	hosts := config.GetHosts()
	require.NoError(t, hosts.Error)
	assert.Equal(t, []any{"bastion", "mqlprod"}, hosts.Data)
}

// Synthetic: an administrator's /etc/ssh/ssh_config next to the vendor file;
// no target showed this. ssh reads /etc and never the vendor file.
func TestSshConfigEtcShadowsVendor(t *testing.T) {
	files := sles161SshFiles(t)
	files["/etc/ssh/ssh_config"] = &mock.MockFileData{Path: "/etc/ssh/ssh_config", Content: "ForwardAgent yes\n"}
	runtime := sshdMockRuntime(t, slesPlatform, nil, files)
	raw, err := CreateResource(runtime, ResourceSshConfig, nil)
	require.NoError(t, err)
	config := raw.(*mqlSshConfig)

	file := config.GetFile()
	require.NoError(t, file.Error)
	assert.Equal(t, "/etc/ssh/ssh_config", file.Data.Path.Data)
	params := config.GetParams()
	require.NoError(t, params.Error)
	assert.Equal(t, map[string]any{"forwardagent": "yes"}, params.Data)
}

// Synthetic: no system-wide client configuration at all; no target showed
// this. ssh runs on its defaults, so the configuration is empty, not an error.
// A path given explicitly still has to exist.
func TestSshConfigSystemFileAbsent(t *testing.T) {
	runtime := sshdMockRuntime(t, slesPlatform, nil, nil)
	raw, err := CreateResource(runtime, ResourceSshConfig, nil)
	require.NoError(t, err)
	config := raw.(*mqlSshConfig)

	params := config.GetParams()
	require.NoError(t, params.Error)
	assert.Empty(t, params.Data)
	blocks := config.GetBlocks()
	require.NoError(t, blocks.Error)
	assert.Empty(t, blocks.Data)
	files := config.GetFiles()
	require.NoError(t, files.Error)
	assert.Empty(t, files.Data)

	raw, err = NewResource(runtime, ResourceSshConfig, map[string]*llx.RawData{
		"path": llx.StringData("/nonexistent/ssh_config"),
	})
	require.NoError(t, err)
	assert.Error(t, raw.(*mqlSshConfig).GetParams().Error)
}

// Measured: keys generated with ssh-keygen (OpenSSH 10.0p2, Debian 13) on
// 2026-12-09 and written to /etc/ssh/ssh_known_hosts, where
// ssh.knownHosts.entries reported 3072, 256 and 384 bits.
func TestKnownHostKeyBits(t *testing.T) {
	assert.Equal(t, int64(3072), knownHostKeyBits("ssh-rsa", "AAAAB3NzaC1yc2EAAAADAQABAAABgQDaUpW45vaww10rtdYbkgOBtvIkzzNX6mcCeVrzh6wfHJglKV9grJWhQvwpnzFRX++Z4wdfPLE1pZNstvynxvYW2oO/YrnOjsSifvOg+xiR92zTjpqn1I8qtjIqJ9jPDREWz0COoy+MSbi7jgAky0viXEtIyFod3IDhwr1a2WMBjj0Tci7NPNVyzU6QEgKDfC9gdDsHWt1VRNxh1IlScG+OdtdaTdaJ9EYoBkRMe+E9tvc/tqlVObDCFTvf1L1ZMqrO7NWx/I29QhFlOi9gvPbygQrHOk8xmo5FWpe/Dxb9gOS1d+z5oEcgdf1nJU44DRqqSiDY8RLczh+evN8XtEoLx5tOcPgxQxZvGmAY15zLH6BZ/4/excfozfY4saA+F2dg6RyfGN7cQt/T545s+jn+Sf4HuRBqqq+iIm996EhzssdazxJQoSN675EumrJPpo3xlDHPqE2zyMvRHUhO7UlU1ErrfVLYmRmj+5a45kGvjBTO9q4jJHiY1IgB+UVhZsk="))
	assert.Equal(t, int64(256), knownHostKeyBits("ssh-ed25519", "AAAAC3NzaC1lZDI1NTE5AAAAIKOLPz04qAoWL7bi5jxBc9P8mnTvGI7XoEqkNu3bgj/e"))
	assert.Equal(t, int64(384), knownHostKeyBits("ecdsa-sha2-nistp384", "AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBF43uIf2DWnNAki9MnrXmLfeKLz8UraOgrUbtBe6LsRfztiHNGHvUwX6qI3dyxO+H+H0nhVjFQwPXKsQeHB9CwDQ17NwPKQpeS3bTmNVu4i2u8cgdsPdbxIj1QrKU0ZNmg=="))

	// Synthetic: a key that does not decode has no size; no target showed this.
	assert.Equal(t, int64(0), knownHostKeyBits("ssh-rsa", "not-base64"))
}

func sshDirs(owner int64, paths ...string) map[string]*mock.MockFileData {
	res := map[string]*mock.MockFileData{}
	for _, p := range paths {
		res[p] = &mock.MockFileData{Path: p, StatData: mock.FileInfo{Mode: os.ModeDir | 0o755, IsDir: true, Uid: owner}}
	}
	return res
}

// Measured: macOS 27.2, OpenSSH 10.5p1, 2026-12-09. The system configuration
// (comments left out) includes 100-macos.conf, whose `Host *` block includes
// crypto.conf; the stdout and stderr are what
// `ssh -G -v -F /etc/ssh/ssh_config mql-effective-config.invalid` printed.
func TestSshConfigEffectiveMacOS(t *testing.T) {
	files := map[string]*mock.MockFileData{
		"/etc/ssh/ssh_config":                  {Path: "/etc/ssh/ssh_config", Content: "Include /etc/ssh/ssh_config.d/*\n"},
		"/etc/ssh/ssh_config.d":                {Path: "/etc/ssh/ssh_config.d", StatData: mock.FileInfo{Mode: os.ModeDir | 0o755, IsDir: true}},
		"/etc/ssh/ssh_config.d/100-macos.conf": {Path: "/etc/ssh/ssh_config.d/100-macos.conf", Content: "Host *\n  SendEnv LANG LC_*\n  Include /etc/ssh/crypto.conf\n"},
		"/etc/ssh/crypto.conf":                 {Path: "/etc/ssh/crypto.conf", Content: "Ciphers ^aes128-gcm@openssh.com,aes256-gcm@openssh.com\nKexAlgorithms ^ecdh-sha2-nistp256\nMACs ^hmac-sha2-256-etm@openssh.com,hmac-sha2-256\n"},
	}
	maps.Copy(files, sshDirs(0, "/", "/etc", "/etc/ssh"))
	commands := map[string]*mock.Command{
		"id -u": {Stdout: "0\n"},
		"ssh -G -v -F /etc/ssh/ssh_config mql-effective-config.invalid": {
			Stdout: "ciphers aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr\n" +
				"kexalgorithms ecdh-sha2-nistp256,mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256\n" +
				"pubkeyacceptedalgorithms ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256\n",
			Stderr: "debug1: OpenSSH_10.5p1, LibreSSL 3.3.6\n" +
				"debug1: Reading configuration data /etc/ssh/ssh_config\n" +
				"debug1: Reading configuration data /etc/ssh/ssh_config.d/100-macos.conf\n" +
				"debug1: /etc/ssh/ssh_config.d/100-macos.conf line 1: Applying options for *\n" +
				"debug1: Reading configuration data /etc/ssh/crypto.conf\n",
		},
	}
	runtime := sshdMockRuntime(t, macosPlatform, commands, files)
	raw, err := CreateResource(runtime, ResourceSshConfig, nil)
	require.NoError(t, err)
	config := raw.(*mqlSshConfig)

	kexs := config.GetEffectiveKexs()
	require.NoError(t, kexs.Error)
	require.NotEmpty(t, kexs.Data)
	assert.Equal(t, "ecdh-sha2-nistp256", kexs.Data[0], "crypto.conf moves ecdh-sha2-nistp256 ahead of the hybrid key exchanges")
	assert.Contains(t, kexs.Data, "mlkem768x25519-sha256")

	pubkey := config.GetEffectivePubkeyAcceptedAlgorithms()
	require.NoError(t, pubkey.Error)
	assert.Equal(t, []any{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"}, pubkey.Data)

	// ssh -G printed no hostkeyalgorithms line here: not reported is null.
	hostkeys := config.GetEffectiveHostkeyalgorithms()
	require.NoError(t, hostkeys.Error)
	assert.True(t, hostkeys.IsNull())

	// The algorithms are set inside `Host *`, not outside any block.
	configured := config.GetKexs()
	require.NoError(t, configured.Error)
	assert.True(t, configured.IsNull())
}

// aliceSshFiles is a user configuration with a relative Include, as written
// on a Debian 13 host on 2026-12-09, owned by owner.
func aliceSshFiles(owner int64) map[string]*mock.MockFileData {
	files := map[string]*mock.MockFileData{
		"/home/alice/.ssh/config":          {Path: "/home/alice/.ssh/config", Content: "Include config.d/*\nKexAlgorithms -sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com\nHost x\n  User y\n", StatData: mock.FileInfo{Mode: 0o600, Uid: owner}},
		"/home/alice/.ssh/config.d/a.conf": {Path: "/home/alice/.ssh/config.d/a.conf", Content: "Ciphers aes256-gcm@openssh.com\n", StatData: mock.FileInfo{Mode: 0o600, Uid: owner}},
	}
	maps.Copy(files, sshDirs(owner, "/home/alice", "/home/alice/.ssh", "/home/alice/.ssh/config.d"))
	maps.Copy(files, sshDirs(0, "/", "/home"))
	return files
}

const aliceSshG = "ssh -G -v -F /home/alice/.ssh/config mql-effective-config.invalid"

// Measured: Debian 13, OpenSSH 10.0p2, 2026-12-09. Run as alice, ssh -G read
// the configuration and its include, and resolved the - modifier.
func TestSshConfigKexsResolvesModifier(t *testing.T) {
	commands := map[string]*mock.Command{"id -u": {Stdout: "1000\n"}, aliceSshG: {
		Stdout: "ciphers aes256-gcm@openssh.com\n" +
			"kexalgorithms mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256\n",
		Stderr: "debug1: Reading configuration data /home/alice/.ssh/config\n" +
			"debug1: Reading configuration data /home/alice/.ssh/config.d/a.conf\n",
	}}
	runtime := sshdMockRuntime(t, linuxPlatform, commands, aliceSshFiles(1000))
	raw, err := NewResource(runtime, ResourceSshConfig, map[string]*llx.RawData{"path": llx.StringData("/home/alice/.ssh/config")})
	require.NoError(t, err)
	config := raw.(*mqlSshConfig)

	kexs := config.GetKexs()
	require.NoError(t, kexs.Error)
	assert.Equal(t, []any{"mlkem768x25519-sha256", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"}, kexs.Data)

	// The included file sets Ciphers outside any block, without a modifier.
	ciphers := config.GetCiphers()
	require.NoError(t, ciphers.Error)
	assert.Equal(t, []any{"aes256-gcm@openssh.com"}, ciphers.Data)
}

// Measured: Debian 13, OpenSSH 10.0p2, 2026-12-09. Run as root, ssh -G
// resolved `Include config.d/*` against /root/.ssh, never read a.conf, and
// printed the default ciphers. Synthetic: the files are owned by root here,
// so the ownership check passes and the file comparison has to catch it.
func TestSshConfigEffectiveRejectsOtherFiles(t *testing.T) {
	commands := map[string]*mock.Command{"id -u": {Stdout: "0\n"}, aliceSshG: {
		Stdout: "ciphers chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr\n",
		Stderr: "debug1: Reading configuration data /home/alice/.ssh/config\n",
	}}
	runtime := sshdMockRuntime(t, linuxPlatform, commands, aliceSshFiles(0))
	raw, err := NewResource(runtime, ResourceSshConfig, map[string]*llx.RawData{"path": llx.StringData("/home/alice/.ssh/config")})
	require.NoError(t, err)
	config := raw.(*mqlSshConfig)

	ciphers := config.GetEffectiveCiphers()
	require.Error(t, ciphers.Error)
	assert.Contains(t, ciphers.Error.Error(), "/home/alice/.ssh/config.d/a.conf")
	assert.Error(t, config.GetKexs().Error, "the - modifier cannot be resolved either")
}

// Synthetic: root scanning alice's configuration; no target showed this.
// alice could add a Match exec block after the check and before ssh -G reads
// the file, so ssh -G is not run.
func TestSshConfigEffectiveRefusesFilesOthersCanWrite(t *testing.T) {
	commands := map[string]*mock.Command{"id -u": {Stdout: "0\n"}, aliceSshG: {
		Stdout: "ciphers aes256-gcm@openssh.com\n",
		Stderr: "debug1: Reading configuration data /home/alice/.ssh/config\ndebug1: Reading configuration data /home/alice/.ssh/config.d/a.conf\n",
	}}
	runtime := sshdMockRuntime(t, linuxPlatform, commands, aliceSshFiles(1000))
	raw, err := NewResource(runtime, ResourceSshConfig, map[string]*llx.RawData{"path": llx.StringData("/home/alice/.ssh/config")})
	require.NoError(t, err)
	ciphers := raw.(*mqlSshConfig).GetEffectiveCiphers()
	require.Error(t, ciphers.Error)
	assert.Contains(t, ciphers.Error.Error(), "owned by uid 1000")

	// A group-writable system include directory.
	files := map[string]*mock.MockFileData{
		"/etc/ssh/ssh_config":   {Path: "/etc/ssh/ssh_config", Content: "Include /etc/ssh/ssh_config.d/*.conf\n"},
		"/etc/ssh/ssh_config.d": {Path: "/etc/ssh/ssh_config.d", StatData: mock.FileInfo{Mode: os.ModeDir | 0o775, IsDir: true}},
	}
	maps.Copy(files, sshDirs(0, "/", "/etc", "/etc/ssh"))
	commands = map[string]*mock.Command{"id -u": {Stdout: "0\n"}, "ssh -G -v -F /etc/ssh/ssh_config mql-effective-config.invalid": {
		Stdout: "kexalgorithms curve25519-sha256\n",
		Stderr: "debug1: Reading configuration data /etc/ssh/ssh_config\n",
	}}
	raw, err = CreateResource(sshdMockRuntime(t, linuxPlatform, commands, files), ResourceSshConfig, nil)
	require.NoError(t, err)
	kexs := raw.(*mqlSshConfig).GetEffectiveKexs()
	require.Error(t, kexs.Error)
	assert.Contains(t, kexs.Error.Error(), "/etc/ssh/ssh_config.d is writable")
}

// Synthetic: a Match exec block; no target showed this. ssh -G would run its
// command, so it is not run at all.
func TestSshConfigEffectiveRefusesMatchExec(t *testing.T) {
	files := map[string]*mock.MockFileData{
		"/etc/ssh/ssh_config": {Path: "/etc/ssh/ssh_config", Content: "Match exec \"touch /tmp/ran\"\n  KexAlgorithms curve25519-sha256\n"},
	}
	commands := map[string]*mock.Command{
		"ssh -G -v -F /etc/ssh/ssh_config mql-effective-config.invalid": {
			Stdout: "kexalgorithms curve25519-sha256\n",
			Stderr: "debug1: Reading configuration data /etc/ssh/ssh_config\n",
		},
	}
	runtime := sshdMockRuntime(t, linuxPlatform, commands, files)
	raw, err := CreateResource(runtime, ResourceSshConfig, nil)
	require.NoError(t, err)
	kexs := raw.(*mqlSshConfig).GetEffectiveKexs()
	require.Error(t, kexs.Error)
	assert.Contains(t, kexs.Error.Error(), "Match exec")
}

// Synthetic: a connection that cannot run commands, such as an image.
func TestSshConfigEffectiveWithoutCommands(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{Platform: linuxPlatform})
	require.NoError(t, err)
	config := &mqlSshConfig{MqlRuntime: &plugin.Runtime{Connection: &noCommandConnection{Connection: conn}}}
	_, err = config.effectiveKexs()
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err))
}

// Synthetic: the stderr of a failed ssh -G ends with the error.
func TestLastLines(t *testing.T) {
	assert.Equal(t, "b; c", lastLines("debug1: a\n\nb\nc\n", 2))
	assert.Equal(t, "a", lastLines("a\n", 3))
}

// Synthetic: OpenSSH before 8.5 prints pubkeyacceptedkeytypes, later releases
// pubkeyacceptedalgorithms (OpenSSH 8.5 release notes); no target here ran a
// release before 8.5.
func TestEffectiveAlgorithmsPubkeyName(t *testing.T) {
	list, err := effectiveAlgorithms(map[string]string{"pubkeyacceptedkeytypes": "ssh-ed25519,rsa-sha2-512"}, "pubkeyacceptedalgorithms")
	require.NoError(t, err)
	assert.Equal(t, []any{"ssh-ed25519", "rsa-sha2-512"}, list)
	list, err = effectiveAlgorithms(map[string]string{"pubkeyacceptedalgorithms": "ssh-ed25519"}, "pubkeyacceptedkeytypes")
	require.NoError(t, err)
	assert.Equal(t, []any{"ssh-ed25519"}, list)
}
