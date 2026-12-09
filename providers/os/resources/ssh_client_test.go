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
