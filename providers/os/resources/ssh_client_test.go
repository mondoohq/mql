// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/types"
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

	// Measured: ubuntu 27.04 (OpenSSH_10.6p2), 2026-12-10, a key from
	// ssh-keygen -t mldsa44-ed25519, for which ssh-keygen -lf printed 512 bits.
	assert.Equal(t, int64(512), knownHostKeyBits("ssh-mldsa44-ed25519", measuredMLDSA44Ed25519Key))

	// Synthetic: a key that does not decode has no size; no target showed this.
	assert.Equal(t, int64(0), knownHostKeyBits("ssh-rsa", "not-base64"))
}

// measuredMLDSA44Ed25519Key is the base64 key of an ssh-keygen -t
// mldsa44-ed25519 key on ubuntu 27.04 (OpenSSH_10.6p2), 2026-12-10.
const measuredMLDSA44Ed25519Key = "AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVAaM4Xc31Fkwv1iLSJ/MkTGu9zmGNaGD61ooexNBbFhzUEToXOvOivqTYqJa1wJWHqij+KrRWEB1iJvOpJg0D1AeTZCZvWKqcVok+Lh4ElFIf3WPZmB6RquS1Y0DVaAH7hjEVlZei9cLiufpMoWVAMxDAIBbK7GO+KDri1oERD1eT0QzghqVNpwCbuxDYaYslsPdskG9xRg+aexMFGOrC/c9dNJqVV1SD/6OPiSujqgLIWbLYD2THC4DhcPJjgSCCkR6RsxRAwq90mkMX2j/3yQQiIF4eaAjEl9pldyVkkQPSiBDCQSqTXbzTWGa8dEsmO0Cd5DGoPSXHWt22XbXpuomCnkjmtzVefyj/kFXy4HvmVRmUmmucf3YHDY4Bwp5yYi4NPFb49Gb6ECoo+glYlEZo5UZLASvoERyG1HboLrm2CNVKFnMf9ACpYHZ0q+dIBTRjFp1K8OeSt6dMgIElUMYO/EmIT4bJDvMJMtIqtd/BTZQiiToTcSeokEjA8jILNu6L7FuDx67GuFJxAdFOZMRWjMwAIRSLRruBEHvXd/ZE/AUhcdQwFCXUeoKMa9hp31xSxZfFaZGWDphHmEhuLoPuThfwVYBxtslmVFUkwi4oxL3cBfI5A4Vmoi9ZnbXQW+VhFBqu23o3GqIHyqLgiYCmlEmIk0DFKhAk/3iSBFUEtEPwCMlRRZDxOVFVVMaZDWUq37MYrtDwpuDqc1bI4Fe7bMWPNyeoP4rx84IuwjyNg1I8GPi0iZzQ+e28uRfkArWeZTFsQ3l2zJ+VKh7E0AUWS+A3pyDHWECHCUgv0vlt0WHLvk4AJ4kwMf0Gy20UTeNPkLkehARDS+LbLNJ7D68VuADatuMGD4Yt+bXmF+PyhzkhOB0jDhGyC9LVO4V3eHMxaEKwtRK5Md4+WzjrJTlZ9IuSQeNUmGy6rcBnbGvwUbB3MbwkW8MANZclxX/DRZudpy+r2mVKbWYG1vhNfrdX7MUO7u4UAH3vdoIqC0JYieBuaAFv3BzQzswTTOeGW6gsyBedFkgf4gMuNoVsY8e9SH+tHYoNLISLZpreEYZvT1ZOo3U/R7r20uHcvfpmqcMzLbQMd4ub7c0IVOwIGtcn+vf5O/nPULMVJAz5Pf2Wus1L6xvGcY0Ljd3iIjjwZc2+j2iDWK7zFVRFwuTpJ4OrOnQw5miHaT0rhlkRWTRgxn7f+e6lYTL+DlRfHU+SX1HQJQiuMnlSwglHGJu0bpsqJQEqQRuuU5E38QXH+2eonSZkJxGMvmSXT9hm97hL83KpUVTnixXQS0gcO/55EtUg+Vt1dgxiCvY/5Vbqw7pTqx7pVmssV6tQ4SvadUPAV4uzvumLKalTU+fGaql9mjo+ArXJgW6L8/4crA5v1OI+FAHgISYHpaKp9bpnxJq9Jf/XqfSDECougj/s6lEE7Pd0eLpbRSf6vOeYwJOWgqywFhesWyhZDsfK4tcNTQs1ZDBXdxkgqtZpHh7vQY3XalbgCggEd5qwRQQuMQCX2SXCfPncYDvo0MYsYnFzbK1A2MxDvxzElPBoJv+mMJ7Ql5tbVk0TouRVaPraxQ01YncCe1xo5ktJOwfEkt0MBJZdxFqHO7VVQl4/KmtItsDZ2kj3w1uyJLmXZBv3b9veARUjK4XXs5jGmvhHoe4JTBQJbSbBrOcLX+2T4RP8kg2uhlbp1S56IZlbifOtDzbkonu1HFnR3yb8eANCRN97Vgs9Xch+Raj0YQYgoMGv6NpQY0fkTQmoI2QEyWGH9rO8WqULRQDujHRimWw/SAo2D+yu3"

func TestSshKeyBitsData(t *testing.T) {
	// Synthetic: a size that is not known (0, as for a security-key type) is
	// null; no target showed this.
	unknown := sshKeyBitsData(0)
	assert.Equal(t, types.Nil, unknown.Type)
	assert.Nil(t, unknown.Value)
	assert.Equal(t, llx.IntData(512), sshKeyBitsData(512))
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
	commands := map[string]*mock.Command{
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
// on a Debian 13 host on 2026-12-09.
func aliceSshFiles() map[string]*mock.MockFileData {
	return map[string]*mock.MockFileData{
		"/home/alice/.ssh/config":          {Path: "/home/alice/.ssh/config", Content: "Include config.d/*\nKexAlgorithms -sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com\nHost x\n  User y\n"},
		"/home/alice/.ssh/config.d":        {Path: "/home/alice/.ssh/config.d", StatData: mock.FileInfo{Mode: os.ModeDir | 0o755, IsDir: true}},
		"/home/alice/.ssh/config.d/a.conf": {Path: "/home/alice/.ssh/config.d/a.conf", Content: "Ciphers aes256-gcm@openssh.com\n"},
	}
}

const aliceSshG = "ssh -G -v -F /home/alice/.ssh/config mql-effective-config.invalid"

// Measured: Debian 13, OpenSSH 10.0p2, 2026-12-09. Run as alice, ssh -G read
// the configuration and its include, and resolved the - modifier.
func TestSshConfigKexsResolvesModifier(t *testing.T) {
	commands := map[string]*mock.Command{aliceSshG: {
		Stdout: "ciphers aes256-gcm@openssh.com\n" +
			"kexalgorithms mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256\n",
		Stderr: "debug1: Reading configuration data /home/alice/.ssh/config\n" +
			"debug1: Reading configuration data /home/alice/.ssh/config.d/a.conf\n",
	}}
	runtime := sshdMockRuntime(t, linuxPlatform, commands, aliceSshFiles())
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
// printed the default ciphers.
func TestSshConfigEffectiveRejectsOtherFiles(t *testing.T) {
	commands := map[string]*mock.Command{aliceSshG: {
		Stdout: "ciphers chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr\n",
		Stderr: "debug1: Reading configuration data /home/alice/.ssh/config\n",
	}}
	runtime := sshdMockRuntime(t, linuxPlatform, commands, aliceSshFiles())
	raw, err := NewResource(runtime, ResourceSshConfig, map[string]*llx.RawData{"path": llx.StringData("/home/alice/.ssh/config")})
	require.NoError(t, err)
	config := raw.(*mqlSshConfig)

	ciphers := config.GetEffectiveCiphers()
	require.Error(t, ciphers.Error)
	assert.Contains(t, ciphers.Error.Error(), "/home/alice/.ssh/config.d/a.conf")
	assert.Error(t, config.GetKexs().Error, "the - modifier cannot be resolved either")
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
