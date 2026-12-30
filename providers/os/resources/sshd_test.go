// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

func TestExpandSshdGlob(t *testing.T) {
	fs := afero.NewMemMapFs()
	files := []string{
		"/etc/ssh/sshd_config",
		"/etc/ssh/decoy.conf",
		"/etc/ssh/sshd_config.d/10-a.conf",
		"/etc/ssh/sshd_config.d/20-b.conf",
		"/etc/ssh/sshd_config.d/nested/deep.conf",
	}
	for _, f := range files {
		require.NoError(t, afero.WriteFile(fs, f, []byte("Port 22\n"), 0o644))
	}
	afs := &afero.Afero{Fs: fs}

	tests := []struct {
		name string
		glob string
		want []string
	}{
		{
			name: "non-glob absolute path is returned as-is",
			glob: "/etc/ssh/sshd_config",
			want: []string{"/etc/ssh/sshd_config"},
		},
		{
			name: "non-glob relative path resolves from /etc/ssh",
			glob: "sshd_config",
			want: []string{"/etc/ssh/sshd_config"},
		},
		{
			name: "absolute glob in a subdirectory",
			glob: "/etc/ssh/sshd_config.d/*.conf",
			want: []string{"/etc/ssh/sshd_config.d/10-a.conf", "/etc/ssh/sshd_config.d/20-b.conf"},
		},
		{
			// Regression: a relative Include glob with a subdirectory must not
			// drop the subdirectory segment and glob one level too shallow.
			name: "relative glob in a subdirectory",
			glob: "sshd_config.d/*.conf",
			want: []string{"/etc/ssh/sshd_config.d/10-a.conf", "/etc/ssh/sshd_config.d/20-b.conf"},
		},
		{
			// Regression: a single-segment relative glob must expand within
			// /etc/ssh, not return the directory itself.
			name: "relative single-segment glob",
			glob: "*.conf",
			want: []string{"/etc/ssh/decoy.conf"},
		},
		{
			name: "glob does not descend into subdirectories",
			glob: "/etc/ssh/*.conf",
			want: []string{"/etc/ssh/decoy.conf"},
		},
		{
			name: "glob against a missing directory yields no matches",
			glob: "/etc/does-not-exist/*.conf",
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := expandSshdGlob(afs, tt.glob)
			require.NoError(t, err)
			require.ElementsMatch(t, tt.want, got)
		})
	}
}

func TestSshdConfigEffectiveAlgorithms(t *testing.T) {
	runtime := sshdEffectiveConfigMockRuntime(t, map[string]*mock.Command{
		sshdEffectiveConfigCommand: {
			Command: sshdEffectiveConfigCommand,
			Stdout: `ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr
macs hmac-sha2-512-etm@openssh.com,hmac-sha2-256
kexalgorithms sntrup761x25519-sha512,mlkem768x25519-sha256,curve25519-sha256
`,
			ExitStatus: 0,
		},
	})

	raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
	require.NoError(t, err)

	config := raw.(*mqlSshdConfig)
	ciphers := config.GetEffectiveCiphers()
	require.NoError(t, ciphers.Error)
	assert.Equal(t, []any{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr"}, ciphers.Data)

	macs := config.GetEffectiveMacs()
	require.NoError(t, macs.Error)
	assert.Equal(t, []any{"hmac-sha2-512-etm@openssh.com", "hmac-sha2-256"}, macs.Data)

	kexs := config.GetEffectiveKexs()
	require.NoError(t, kexs.Error)
	assert.Equal(t, []any{"sntrup761x25519-sha512", "mlkem768x25519-sha256", "curve25519-sha256"}, kexs.Data)
}

// The Solaris sshd is not on the PATH: a bare `sshd -T` fails there with
// "command not found".
func TestSshdConfigEffectiveAlgorithmsSolaris(t *testing.T) {
	runtime := sshdEffectiveConfigMockRuntimeOn(t, &inventory.Platform{
		Name:    "solaris",
		Family:  []string{"unix", "os"},
		Version: "11.4",
	}, map[string]*mock.Command{
		solarisSshdEffectiveConfigCommand: {
			Command:    solarisSshdEffectiveConfigCommand,
			Stdout:     "ciphers chacha20-poly1305@openssh.com,aes128-gcm@openssh.com\n",
			ExitStatus: 0,
		},
	})

	raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
	require.NoError(t, err)

	ciphers := raw.(*mqlSshdConfig).GetEffectiveCiphers()
	require.NoError(t, ciphers.Error)
	assert.Equal(t, []any{"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com"}, ciphers.Data)
}

func TestSshdConfigEffectiveAlgorithmsCustomPath(t *testing.T) {
	command := sshdEffectiveConfigCommand + " -f '/tmp/sshd config'"
	runtime := sshdEffectiveConfigMockRuntime(t, map[string]*mock.Command{
		command: {
			Command:    command,
			Stdout:     "ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com\n",
			ExitStatus: 0,
		},
	})

	raw, err := NewResource(runtime, ResourceSshdConfig, map[string]*llx.RawData{
		"path": llx.StringData("/tmp/sshd config"),
	})
	require.NoError(t, err)

	config := raw.(*mqlSshdConfig)
	ciphers := config.GetEffectiveCiphers()
	require.NoError(t, ciphers.Error)
	assert.Equal(t, []any{"aes256-gcm@openssh.com", "aes128-gcm@openssh.com"}, ciphers.Data)
}

func TestSshdConfigEffectiveAlgorithmsCommandFailure(t *testing.T) {
	runtime := sshdEffectiveConfigMockRuntime(t, map[string]*mock.Command{
		sshdEffectiveConfigCommand: {
			Command:    sshdEffectiveConfigCommand,
			Stderr:     "bad sshd configuration",
			ExitStatus: 255,
		},
	})

	raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
	require.NoError(t, err)

	config := raw.(*mqlSshdConfig)
	ciphers := config.GetEffectiveCiphers()
	require.ErrorContains(t, ciphers.Error, "sshd -T failed (exit 255): bad sshd configuration")
}

func TestSshdConfigEffectiveAlgorithmsNotInstalled(t *testing.T) {
	runtime := sshdEffectiveConfigMockRuntime(t, map[string]*mock.Command{
		sshdEffectiveConfigCommand: {
			Command:    sshdEffectiveConfigCommand,
			Stderr:     "sh: 1: sshd: not found\n",
			ExitStatus: 127,
		},
	})

	raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
	require.NoError(t, err)

	ciphers := raw.(*mqlSshdConfig).GetEffectiveCiphers()
	require.EqualError(t, ciphers.Error, "sshd -T failed (exit 127): sh: 1: sshd: not found")
}

// sshd -T that exits 0 without printing anything did not run. Windows 10
// 22H2's inbox sshd.exe fails to load (0xC0000139) and cmd.exe over WinRM
// reports exit 0, empty stdout and empty stderr.
func TestSshdConfigEffectiveAlgorithmsEmptyOutput(t *testing.T) {
	tests := []struct {
		name     string
		platform *inventory.Platform
		stdout   string
		stderr   string
		wantErr  string
	}{
		{
			name:     "windows loader failure",
			platform: windowsPlatform,
			wantErr:  "sshd -T printed no configuration",
		},
		{
			name:     "windows blank lines only",
			platform: windowsPlatform,
			stdout:   "\r\n\r\n",
			wantErr:  "sshd -T printed no configuration",
		},
		{
			name:     "linux with stderr",
			platform: linuxPlatform,
			stderr:   "sshd: error while loading shared libraries\n",
			wantErr:  "sshd -T printed no configuration: sshd: error while loading shared libraries",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runtime := sshdMockRuntime(t, tt.platform, map[string]*mock.Command{
				sshdEffectiveConfigCommand: {
					Command: sshdEffectiveConfigCommand,
					Stdout:  tt.stdout,
					Stderr:  tt.stderr,
				},
			}, nil)
			raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
			require.NoError(t, err)
			config := raw.(*mqlSshdConfig)

			ciphers := config.GetEffectiveCiphers()
			require.EqualError(t, ciphers.Error, tt.wantErr)
			assert.Nil(t, ciphers.Data)
			macs := config.GetEffectiveMacs()
			require.EqualError(t, macs.Error, tt.wantErr)
			kexs := config.GetEffectiveKexs()
			require.EqualError(t, kexs.Error, tt.wantErr)
		})
	}
}

func sshdEffectiveConfigMockRuntime(t *testing.T, commands map[string]*mock.Command) *plugin.Runtime {
	t.Helper()
	return sshdEffectiveConfigMockRuntimeOn(t, &inventory.Platform{
		Name:    "linux",
		Family:  []string{"linux", "unix", "os"},
		Version: "test",
	}, commands)
}

func sshdEffectiveConfigMockRuntimeOn(t *testing.T, platform *inventory.Platform, commands map[string]*mock.Command) *plugin.Runtime {
	t.Helper()

	asset := &inventory.Asset{Platform: platform}
	conn, err := mock.New(0, asset, mock.WithData(&mock.TomlData{
		Commands: commands,
		Files:    map[string]*mock.MockFileData{},
	}))
	require.NoError(t, err)

	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

// windowsSshdConfig is the non-comment part of C:\ProgramData\ssh\sshd_config
// that Windows Server 2025 (OpenSSH_for_Windows_9.5p2) writes on the first
// start of the sshd service, plus an Include line to exercise resolution
// against %ProgramData%\ssh.
const windowsSshdConfig = `AuthorizedKeysFile	.ssh/authorized_keys
Subsystem	sftp	sftp-server.exe
AllowGroups administrators "openssh users"
Include sshd_config.d\hardening.conf

Match Group administrators
       AuthorizedKeysFile __PROGRAMDATA__/ssh/administrators_authorized_keys
`

func TestSshdConfigWindowsDefaultPath(t *testing.T) {
	runtime := sshdMockRuntime(t, windowsPlatform, nil, map[string]*mock.MockFileData{
		`C:\ProgramData\ssh\sshd_config`: {
			Path:    `C:\ProgramData\ssh\sshd_config`,
			Content: windowsSshdConfig,
		},
		`C:\ProgramData\ssh\sshd_config.d\hardening.conf`: {
			Path:    `C:\ProgramData\ssh\sshd_config.d\hardening.conf`,
			Content: "Ciphers aes256-gcm@openssh.com,aes128-gcm@openssh.com\n",
		},
	})

	raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
	require.NoError(t, err)
	config := raw.(*mqlSshdConfig)

	file := config.GetFile()
	require.NoError(t, file.Error)
	assert.Equal(t, `C:\ProgramData\ssh\sshd_config`, file.Data.Path.Data)

	params := config.GetParams()
	require.NoError(t, params.Error)
	assert.Equal(t, ".ssh/authorized_keys", params.Data["AuthorizedKeysFile"])
	assert.Equal(t, "sftp sftp-server.exe", params.Data["Subsystem"])

	ciphers := config.GetCiphers()
	require.NoError(t, ciphers.Error)
	assert.Equal(t, []any{"aes256-gcm@openssh.com", "aes128-gcm@openssh.com"}, ciphers.Data)

	blocks := config.GetBlocks()
	require.NoError(t, blocks.Error)
	var criteria []string
	for _, b := range blocks.Data {
		criteria = append(criteria, b.(*mqlSshdConfigMatchBlock).Criteria.Data)
	}
	assert.Contains(t, criteria, "Group administrators")
}

func TestSshdConfigLinuxDefaultPath(t *testing.T) {
	runtime := sshdMockRuntime(t, linuxPlatform, nil, map[string]*mock.MockFileData{
		"/etc/ssh/sshd_config": {
			Path:    "/etc/ssh/sshd_config",
			Content: "Ciphers aes256-ctr\n",
		},
		`C:\ProgramData\ssh\sshd_config`: {
			Path:    `C:\ProgramData\ssh\sshd_config`,
			Content: "Ciphers aes128-ctr\n",
		},
	})

	raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
	require.NoError(t, err)
	config := raw.(*mqlSshdConfig)

	file := config.GetFile()
	require.NoError(t, file.Error)
	assert.Equal(t, "/etc/ssh/sshd_config", file.Data.Path.Data)

	ciphers := config.GetCiphers()
	require.NoError(t, ciphers.Error)
	assert.Equal(t, []any{"aes256-ctr"}, ciphers.Data)
}

func TestExpandWindowsSshdGlob(t *testing.T) {
	fs := afero.NewMemMapFs()
	for _, f := range []string{
		"C:/ProgramData/ssh/sshd_config",
		"C:/ProgramData/ssh/sshd_config.d/10-a.conf",
		"C:/ProgramData/ssh/sshd_config.d/20-b.conf",
		"C:/ProgramData/ssh/sshd_config.d/30-c.CONF",
		"D:/ssh/extra.conf",
	} {
		require.NoError(t, afero.WriteFile(fs, f, []byte("Port 22\n"), 0o644))
	}
	afs := &afero.Afero{Fs: fs}

	tests := []struct {
		name string
		glob string
		want []string
	}{
		{
			name: "relative path resolves from ProgramData",
			glob: `sshd_config.d\10-a.conf`,
			want: []string{`C:\ProgramData\ssh\sshd_config.d\10-a.conf`},
		},
		{
			name: "relative glob with forward slashes",
			glob: "sshd_config.d/*.conf",
			want: []string{`C:\ProgramData\ssh\sshd_config.d\10-a.conf`, `C:\ProgramData\ssh\sshd_config.d\20-b.conf`},
		},
		{
			name: "__PROGRAMDATA__ token is absolute",
			glob: "__PROGRAMDATA__/ssh/sshd_config.d/2*.conf",
			want: []string{`C:\ProgramData\ssh\sshd_config.d\20-b.conf`},
		},
		{
			name: "drive-letter glob",
			glob: `D:\ssh\*.conf`,
			want: []string{`D:\ssh\extra.conf`},
		},
		{
			name: "drive-letter path is not joined to ProgramData",
			glob: `D:\ssh\extra.conf`,
			want: []string{`D:\ssh\extra.conf`},
		},
		{
			name: "missing directory yields no matches",
			glob: `sshd_config.missing\*.conf`,
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := expandWindowsSshdGlob(afs, tt.glob)
			require.NoError(t, err)
			require.ElementsMatch(t, tt.want, got)
		})
	}
}

func TestSshdConfigEffectiveWindows(t *testing.T) {
	// `sshd -T` output from Windows Server 2025 (OpenSSH_for_Windows_9.5p2)
	// with the default configuration.
	stdout := `ciphers chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com
macs umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512
kexalgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha256
`
	t.Run("default path runs sshd -T", func(t *testing.T) {
		runtime := sshdMockRuntime(t, windowsPlatform, map[string]*mock.Command{
			sshdEffectiveConfigCommand: {Command: sshdEffectiveConfigCommand, Stdout: stdout},
		}, map[string]*mock.MockFileData{
			`C:\ProgramData\ssh\sshd_config`: {Path: `C:\ProgramData\ssh\sshd_config`, Content: windowsSshdConfig},
		})
		raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
		require.NoError(t, err)
		kexs := raw.(*mqlSshdConfig).GetEffectiveKexs()
		require.NoError(t, kexs.Error)
		assert.Len(t, kexs.Data, 9)
		assert.Equal(t, "curve25519-sha256", kexs.Data[0])
	})

	t.Run("custom path is double-quoted for cmd.exe", func(t *testing.T) {
		// cmd.exe passes single quotes through literally, and sshd then
		// fails with "'C:\...': Invalid argument" (observed on Windows
		// Server 2022 and 2025 over WinRM).
		command := sshdEffectiveConfigCommand + ` -f "C:\sshd test\sshd_config"`
		runtime := sshdMockRuntime(t, windowsPlatform, map[string]*mock.Command{
			command: {Command: command, Stdout: stdout},
		}, nil)
		raw, err := NewResource(runtime, ResourceSshdConfig, map[string]*llx.RawData{
			"path": llx.StringData(`C:\sshd test\sshd_config`),
		})
		require.NoError(t, err)
		ciphers := raw.(*mqlSshdConfig).GetEffectiveCiphers()
		require.NoError(t, ciphers.Error)
		assert.Equal(t, "chacha20-poly1305@openssh.com", ciphers.Data[0])
	})
}

func TestSshdConfigEffectiveWindowsRejectsExpandablePath(t *testing.T) {
	for _, path := range []string{`C:\%USERNAME%\sshd_config`, `C:\$(whoami)\sshd_config`, "C:\\a`b\\sshd_config", "C:\\a\u201cb\\sshd_config", "C:\\a\nb\\sshd_config"} {
		t.Run(path, func(t *testing.T) {
			runtime := sshdMockRuntime(t, windowsPlatform, nil, nil)
			raw, err := NewResource(runtime, ResourceSshdConfig, map[string]*llx.RawData{
				"path": llx.StringData(path),
			})
			require.NoError(t, err)
			ciphers := raw.(*mqlSshdConfig).GetEffectiveCiphers()
			require.ErrorContains(t, ciphers.Error, "Windows shell would expand")
		})
	}
}

func sshdMockRuntime(t *testing.T, pf *inventory.Platform, commands map[string]*mock.Command, files map[string]*mock.MockFileData) *plugin.Runtime {
	t.Helper()
	if files == nil {
		files = map[string]*mock.MockFileData{}
	}
	conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(&mock.TomlData{
		Commands: commands,
		Files:    files,
	}))
	require.NoError(t, err)
	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

// An image cannot run `sshd -T`. With structured errors that is a
// not-applicable error, not an empty list that reads as "accepts no
// ciphers"; without, the v13 empty list stays.
func TestSshdEffectiveOnAConnectionWithoutCommands(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix"}}})
	require.NoError(t, err)
	newConfig := func() *mqlSshdConfig {
		return &mqlSshdConfig{MqlRuntime: &plugin.Runtime{Connection: &noCommandConnection{Connection: conn}}}
	}

	withStructuredErrors(t, true)
	_, err = newConfig().effectiveCiphers()
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err))

	withStructuredErrors(t, false)
	ciphers, err := newConfig().effectiveCiphers()
	require.NoError(t, err)
	assert.Empty(t, ciphers)
}

// Measured: debian:bookworm (OpenSSH_9.2), 2026-12-03, `sshd -T` with four
// HostKey lines and restricted HostKeyAlgorithms and PubkeyAcceptedAlgorithms
// in /etc/ssh/sshd_config.d/crypto.conf (only the lines this test reads).
const bookwormRestrictedSshdT = `port 22
hostkeyalgorithms ssh-ed25519,ecdsa-sha2-nistp384,rsa-sha2-512,ssh-dss
pubkeyacceptedalgorithms ssh-ed25519,rsa-sha2-512
hostkey /etc/ssh/weak_rsa_key
hostkey /etc/ssh/legacy_dsa_key
hostkey /etc/ssh/p384_key
hostkey /etc/ssh/nopub_key
`

// Measured: the .pub files of the host keys above, debian:bookworm,
// 2026-12-03. The expected values are what `ssh-keygen -lf` printed.
const (
	bookwormWeakRSAPub   = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQCoLD6eZsS1yipKcW0K/hNtCHoMwz6F6F1s0D/SVyukaruGeHX6QJgmEBfk9HPONBd0kWec1IRhgV8QoqfCswf7M2XhzocBnaxJI+7PjbemY4IwUNtUVsmqkdVz41xFJX8C2toXToI+W1VrUDXe3p4fx/peKvCMQJZR7t6nuZw2YQ== weak-rsa\n"
	bookwormLegacyDSAPub = "ssh-dss AAAAB3NzaC1kc3MAAACBAPuTleleKhXtqBRQruoculDZJO0bvfw1TDFxioOpVndudMTWetqIiFNscIwo5KNrO4bxiWXvoNV6qfB8tq3KuQGQ9AnXlHljeQ4I2p8GdlX2VuVUGjuFeTX/G05T0wReRo483KqkL9PgamUo5XBGdCCA58D9xJ/rSsCmzfCiZKi1AAAAFQCPRmVTFta7EncfwT7NA2+6SQjHSQAAAIBPsXodZypuNEeKu84/0QKCkzGYqUC3VMKeVs8fr4pgUcpeF1K1ju8ujyJDCeNDP1yIWCgYLx7YZfWWrVyLkxaJHA+psAoyeoRzHvi37XJN+L+3v8aQvqrF+Tjs/AsOTXMyxz0o6LUC+gkKSTcxa6iBmNTtkoxzeuPeO4JjkPsHRQAAAIEA2vNxW9jpeFQidwx31HsotmP5rZWP9tpEwiX16Ngub2zdZ2fCHp60HenkTA7dGVnkDcUb8grYdr1T5kwheV5GVHUbn8kiqV64Z2MJHHj2MYrEyjlFHcB5DJQudPOgr6TW3DZLb6uCoqiYjoq7wXY8Nt6wPufuFSD1wkTNvRdww3k= legacy-dsa\n"
	bookwormP384Pub      = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBJ2W5872Wb5ieaAp2Rs1YDolGpsfBGy/Sr+NPG6ZSnAq0z49iS2x6+kIKrB+rpHCCeUkFsQGarJCtcn1Oox/HPmv+jehs94UU/uFOKt64RZ1GkqqGSajRR0zyQuxffXyrw== p384\n"
	bookwormEd25519Pub   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINv6p/Ml+XjvGXHP8q/YANM+h0rFAeiq8A4eZnk0PBib root@f42c73bfde5f\n"
	// alpine:3.25 (OpenSSH_10.6p2), generated by ssh-keygen -A, 2026-12-05.
	alpine325MLDSAPub = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkAAAVACuGFB9huEC+9suPn2vf3sJ3pQ9kzSiK7+KGHZDZ/Ao8He97ZkmGjLJKAYi9PigQA45Odx8es4Ex5EBwZtki0rznftcIfDktNP2fQ5vsS1JQIyhkpmxnsuM1nLVlOkaRssnaNbh4GgWfwrOqmRRiESMDKIzTR28qhGGEXm3lB50SVR2AhQNdUFHuHassoEyI7UFPmMPPGK58t9DW+28+6a/VsB7Yf2qeIddrhAKha6i8qatwym3S7FRfimtYYFPxuDIkihg5iJzQeIUoGNK60XoxZH+RkG1shy7fe0W4rJZSS8Ck+VOEJ26+6sB4/ZtPw6xONYhyzXcJ/PitG20aXR6Hrkc7BzVhyzfLHE3DyhSwFhVWu/WI95HjapTHkVslA0V/nYduoh3hjBc5ViBM5z/eyXEhU1SWXaDhUqOA+/0D5xwJFy5jlfp4ekkzrdXpkpD9E0cAmJXttNqXCwTxuQCAm8nVwrb3tMGjgpLT23kkTVWemeFmLroxjm6RU4oJt0Jtz4i4RFhJvPXsI3EXFqGmojazNue61gHMWa44PKoOXgkSAHCuZMbNm9gyKpO6AtyKcoAoG2AT/K4WTFy6EHJB5wlz8hLPWTmhtetR13t307kg3ef/f3WHcfw37oYXsOU0wxYnJe7vGTCNy6Oa0zuDXKOIEToYdZ0cg934bIeyCZnyOdB8BFH/leFLfbbXOdCXNL9dgWsgD93Xap3ZOTui2GoIszPieM68slN5qp9nFaJ29nmVWVOkAr4+jADjDe4gFrvwRDijZ5ClAC93TOL8YSzOCPLZpUd5TKwk4+ejOwf9Y9inY6pbz8uhLkBdrvfckJbob3UBy3q6OE8QZL60QIEe6QgHgH4IbitqbJSNgu+ViMVLGnA4FMDww8b5xUhlfTvdGuJHbzvbKi/l9pTVGgW3Mzr0KRPXhZEqWZuHbsi9uR3QW8WUy25GUeHl5ckK9y0ZpJVbF0YJcXIe2vgFwpkMrG3NjBhPGMr3sT43iu3bUJkkcHzFQiqPGRFVW30S0sbOyuKMzihfXemctD8902PH00dZoOKHrP3C4lV/3Aj7Yd+o62l3jKFKsFrA/5umagCRSIFzplHnM0dsoK+Vujpf9DhUokJWeoZF/Iv/qhD7xlUr2o/umv0gBlF+fF2qpFXxzUUVaglpq0Y9OmU0MBOhgypdrBbR50QYUnd4T8d1wE2wUXBBQ4vqrLo1/dXO706L8NCrcB162aCHUIUO4cT8Dclm92sgtDYDHWV6/mgmaPS31BkLf49YW4DaGUdPkpUczuVxzlHAfIJCqPnAtfWjVmnDCKx49Cpyf86pSCl4PQpDeC60LckGn+Brq9fDJVGtkrL4SQRmRRQbrTyh+hlat4tD7knZy13ocaRN8Y+dtSE3jUCmDaNUE3R24qvgEiWRjO/buBPjppBiui+pOa0D+Gusp+RHrvGPrvJes7PIiUlArzdvnPzbU6NGsB+jI1Roi8fuDrrZqPOohbGYh2W0YnYJO1U7YzJLapSxxiE1qIlxD6BcT+ClxUA6FgS4gJWNuUg72fdUffrRcxWkVujHdfKoihL53KhsOJdx1U36dbhlcND6rNoBKJOmOO5BI9xhiAxfbekL6uMWFQGsQHOCkgWzEcIZDCe33UnGXFJgI/FwzLB2O3vUSZnsCs046n3Xb/VB9BzXUtWyMi9inAxijaFmdw0Ok5WS/cNmD2ejQ6RMDrr8UwDDg84++vg6qWZvABtCRNRUpP1NLYEncUm0KDMk80bA9r2h8a5hzcrDI3fEjQ1lWg+FGL73J root@08fb982450f8\n"
)

func TestParseEffectiveSshdConfigRepeatedKeys(t *testing.T) {
	// Measured: debian:bookworm, see bookwormRestrictedSshdT.
	params := parseEffectiveSshdConfig(bookwormRestrictedSshdT)
	assert.Equal(t, "/etc/ssh/weak_rsa_key,/etc/ssh/legacy_dsa_key,/etc/ssh/p384_key,/etc/ssh/nopub_key", params["hostkey"])
	assert.Equal(t, "22", params["port"])

	// Synthetic: a single-valued keyword printed twice keeps the last value; no target showed this.
	params = parseEffectiveSshdConfig("ciphers aes128-ctr\nciphers aes256-gcm@openssh.com\n")
	assert.Equal(t, "aes256-gcm@openssh.com", params["ciphers"])
}

// Measured: debian:bookworm (OpenSSH_9.2), 2026-12-03, `sshd -T` with
// "AllowUsers alice bob", "AllowUsers carol", "DenyUsers mallory",
// "DenyUsers eve trudy", "Port 22", "Port 2222", "AuthorizedKeysFile
// .ssh/authorized_keys .ssh/ak2" and "PermitOpen host1:22 host2:80" set
// (only the lines this test reads, in the order sshd printed them).
const bookwormMultiValueSshdT = `port 22
port 2222
authorizedkeysfile .ssh/authorized_keys .ssh/ak2
allowusers alice
allowusers bob
allowusers carol
denyusers mallory
denyusers eve
denyusers trudy
subsystem foo /bin/foo
subsystem sftp /usr/lib/openssh/sftp-server
permitopen host1:22 host2:80
`

func TestParseEffectiveSshdConfigMultiValueKeywords(t *testing.T) {
	// Measured: debian:bookworm, see bookwormMultiValueSshdT.
	params := parseEffectiveSshdConfig(bookwormMultiValueSshdT)
	assert.Equal(t, "alice,bob,carol", params["allowusers"])
	assert.Equal(t, "mallory,eve,trudy", params["denyusers"])
	assert.Equal(t, "22,2222", params["port"])
	assert.Equal(t, "foo /bin/foo,sftp /usr/lib/openssh/sftp-server", params["subsystem"])
	// sshd prints these on one line with all their values.
	assert.Equal(t, ".ssh/authorized_keys .ssh/ak2", params["authorizedkeysfile"])
	assert.Equal(t, "host1:22 host2:80", params["permitopen"])
}

func TestSshdConfigEffectiveHostAndPubkeyAlgorithms(t *testing.T) {
	// Measured: debian:bookworm, see bookwormRestrictedSshdT.
	runtime := sshdEffectiveConfigMockRuntime(t, map[string]*mock.Command{
		sshdEffectiveConfigCommand: {Command: sshdEffectiveConfigCommand, Stdout: bookwormRestrictedSshdT},
	})
	raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
	require.NoError(t, err)
	config := raw.(*mqlSshdConfig)

	hka := config.GetEffectiveHostkeyalgorithms()
	require.NoError(t, hka.Error)
	assert.Equal(t, []any{"ssh-ed25519", "ecdsa-sha2-nistp384", "rsa-sha2-512", "ssh-dss"}, hka.Data)

	pka := config.GetEffectivePubkeyAcceptedAlgorithms()
	require.NoError(t, pka.Error)
	assert.Equal(t, []any{"ssh-ed25519", "rsa-sha2-512"}, pka.Data)

	// Synthetic: OpenSSH before 8.5 prints pubkeyacceptedkeytypes; no target showed this.
	runtime = sshdEffectiveConfigMockRuntime(t, map[string]*mock.Command{
		sshdEffectiveConfigCommand: {Command: sshdEffectiveConfigCommand, Stdout: "pubkeyacceptedkeytypes ssh-ed25519,ssh-rsa\n"},
	})
	raw, err = CreateResource(runtime, ResourceSshdConfig, nil)
	require.NoError(t, err)
	pka = raw.(*mqlSshdConfig).GetEffectivePubkeyAcceptedAlgorithms()
	require.NoError(t, pka.Error)
	assert.Equal(t, []any{"ssh-ed25519", "ssh-rsa"}, pka.Data)
}

type hostKeyRow struct {
	path, typ, fingerprint string
	bits                   int64
}

func hostKeyRows(t *testing.T, config *mqlSshdConfig) []hostKeyRow {
	t.Helper()
	keys := config.GetHostPublicKeys()
	require.NoError(t, keys.Error)
	rows := []hostKeyRow{}
	for _, k := range keys.Data {
		key := k.(*mqlSshdConfigHostKey)
		rows = append(rows, hostKeyRow{key.Path.Data, key.Type.Data, key.Fingerprint.Data, key.Bits.Data})
	}
	return rows
}

func TestSshdConfigHostPublicKeys(t *testing.T) {
	weakRSA := hostKeyRow{"/etc/ssh/weak_rsa_key", "ssh-rsa", "SHA256:JJGl7liFQRf5I36UpKbtu96W5vowQNFcr+g9tYFc2n8", 1024}
	legacyDSA := hostKeyRow{"/etc/ssh/legacy_dsa_key", "ssh-dss", "SHA256:VaHgCfSUP/SAu87yY6WwM3yAufyF6RnXtBBjooZYaoM", 1024}
	p384 := hostKeyRow{"/etc/ssh/p384_key", "ecdsa-sha2-nistp384", "SHA256:VOIqqDwBsUukDZid4eiMIy7R+ThcTRqNXWBXQ9qP/LE", 384}
	ed25519 := hostKeyRow{"/etc/ssh/ssh_host_ed25519_key", "ssh-ed25519", "SHA256:hUnfzhgr11g8oIqdyC1Mqpai0g/YZprB3dow64h92/8", 256}

	pubFiles := func(extra map[string]string) map[string]*mock.MockFileData {
		files := map[string]*mock.MockFileData{}
		for p, c := range map[string]string{
			"/etc/ssh/weak_rsa_key.pub":         bookwormWeakRSAPub,
			"/etc/ssh/legacy_dsa_key.pub":       bookwormLegacyDSAPub,
			"/etc/ssh/p384_key.pub":             bookwormP384Pub,
			"/etc/ssh/ssh_host_ed25519_key.pub": bookwormEd25519Pub,
			"/etc/ssh/ssh_host_garbage_key.pub": "not a key\n",
		} {
			files[p] = &mock.MockFileData{Path: p, Content: c}
		}
		for p, c := range extra {
			files[p] = &mock.MockFileData{Path: p, Content: c}
		}
		return files
	}

	t.Run("hostkey lines of sshd -T", func(t *testing.T) {
		// Measured: debian:bookworm as root; nopub_key has no .pub file and
		// is left out, as in the live scan.
		runtime := sshdMockRuntime(t, linuxPlatform, map[string]*mock.Command{
			sshdEffectiveConfigCommand: {Command: sshdEffectiveConfigCommand, Stdout: bookwormRestrictedSshdT},
		}, pubFiles(map[string]string{"/etc/ssh/sshd_config": "Port 22\n"}))
		raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
		require.NoError(t, err)
		assert.Equal(t, []hostKeyRow{weakRSA, legacyDSA, p384}, hostKeyRows(t, raw.(*mqlSshdConfig)))
	})

	t.Run("configured HostKey when sshd -T fails", func(t *testing.T) {
		// Measured: debian:bookworm, sshd -T as a non-root user exits 1
		// because it cannot read the private keys.
		runtime := sshdMockRuntime(t, linuxPlatform, map[string]*mock.Command{
			sshdEffectiveConfigCommand: {Command: sshdEffectiveConfigCommand, Stderr: "sshd: no hostkeys available -- exiting.\n", ExitStatus: 1},
		}, pubFiles(map[string]string{
			"/etc/ssh/sshd_config": "HostKey /etc/ssh/p384_key\nHostKey /etc/ssh/legacy_dsa_key\n",
		}))
		raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
		require.NoError(t, err)
		config := raw.(*mqlSshdConfig)
		assert.Equal(t, []hostKeyRow{p384, legacyDSA}, hostKeyRows(t, config))
		assert.Error(t, config.GetEffectiveHostkeyalgorithms().Error)
	})

	t.Run("OpenSSH defaults without sshd -T or HostKey", func(t *testing.T) {
		// Measured: debian:bookworm's default configuration sets no HostKey and
		// sshd -T lists rsa, ecdsa and ed25519; only the ed25519 .pub file is
		// given here. The garbage .pub is synthetic and never read.
		conn, err := mock.New(0, &inventory.Asset{Platform: linuxPlatform}, mock.WithData(&mock.TomlData{
			Files: pubFiles(map[string]string{"/etc/ssh/sshd_config": "PermitRootLogin no\n"}),
		}))
		require.NoError(t, err)
		runtime := &plugin.Runtime{Connection: &noCommandConnection{Connection: conn}, Resources: &syncx.Map[plugin.Resource]{}}
		raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
		require.NoError(t, err)
		assert.Equal(t, []hostKeyRow{ed25519}, hostKeyRows(t, raw.(*mqlSshdConfig)))
	})

	t.Run("OpenSSH 10.6 defaults include the ML-DSA hybrid key", func(t *testing.T) {
		// Measured: alpine:3.25 (OpenSSH_10.6p2), 2026-12-05. The default
		// configuration sets no HostKey, sshd -T lists rsa, ecdsa, ed25519
		// and mldsa44_ed25519, and ssh-keygen -lf printed this fingerprint and
		// 512 bits for the ML-DSA key. Only the ed25519 and ML-DSA .pub files
		// are given.
		mldsa := hostKeyRow{"/etc/ssh/ssh_host_mldsa44_ed25519_key", "ssh-mldsa44-ed25519", "SHA256:8dKCt/UjXiQeVRHX5aLRfYc9rGJhSA3zCEmI7+Hb0+Y", 512}
		conn, err := mock.New(0, &inventory.Asset{Platform: linuxPlatform}, mock.WithData(&mock.TomlData{
			Files: pubFiles(map[string]string{
				"/etc/ssh/sshd_config":                      "PermitRootLogin no\n",
				"/etc/ssh/ssh_host_mldsa44_ed25519_key.pub": alpine325MLDSAPub,
			}),
		}))
		require.NoError(t, err)
		runtime := &plugin.Runtime{Connection: &noCommandConnection{Connection: conn}, Resources: &syncx.Map[plugin.Resource]{}}
		raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
		require.NoError(t, err)
		assert.Equal(t, []hostKeyRow{ed25519, mldsa}, hostKeyRows(t, raw.(*mqlSshdConfig)))
	})

	t.Run("unreadable .pub content is left out", func(t *testing.T) {
		// Synthetic: a .pub file holding no key; no target showed this.
		runtime := sshdMockRuntime(t, linuxPlatform, map[string]*mock.Command{
			sshdEffectiveConfigCommand: {Command: sshdEffectiveConfigCommand, Stdout: "hostkey /etc/ssh/ssh_host_garbage_key\nhostkey /etc/ssh/p384_key\n"},
		}, pubFiles(map[string]string{"/etc/ssh/sshd_config": "Port 22\n"}))
		raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
		require.NoError(t, err)
		assert.Equal(t, []hostKeyRow{p384}, hostKeyRows(t, raw.(*mqlSshdConfig)))
	})
}

func TestModifiesSshdDefaultList(t *testing.T) {
	for value, want := range map[string]bool{
		// Measured: macOS 26.6.2 and 27.2, /etc/ssh/crypto.conf.
		"^hmac-sha2-256-etm@openssh.com,hmac-sha2-256": true,
		// Synthetic: the other two operators of sshd_config(5).
		"+3des-cbc":                      true,
		"-chacha20-poly1305@openssh.com": true,
		" ^ecdh-sha2-nistp256":           true,
		// Synthetic: replacement lists and an empty value.
		"aes256-gcm@openssh.com,aes128-ctr": false,
		"":                                  false,
	} {
		assert.Equal(t, want, modifiesSshdDefaultList(value), value)
	}
}

// Measured: macOS 27.2 (OpenSSH_10.5p1), 2026-12-05. /etc/ssh/sshd_config
// includes /etc/ssh/crypto.conf, which only puts Apple's preferred entries
// first; `sudo sshd -T` lists the whole default list behind them (only the
// lines this test reads, in the mixed case OpenSSH 10.5 prints).
const (
	macos27SshdConfig = "Include /etc/ssh/crypto.conf\nInclude /etc/ssh/sshd_config.d/*\n"
	macos27CryptoConf = `Ciphers ^aes128-gcm@openssh.com,aes256-gcm@openssh.com
KexAlgorithms ^ecdh-sha2-nistp256
MACs ^hmac-sha2-256-etm@openssh.com,hmac-sha2-256
`
	macos27SshdT = `Port 22
Ciphers aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr
Macs hmac-sha2-256-etm@openssh.com,hmac-sha2-256,umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-512,hmac-sha1
KexAlgorithms ecdh-sha2-nistp256,mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp384,ecdh-sha2-nistp521
`
)

func TestSshdConfigAlgorithmListModifiesDefault(t *testing.T) {
	macosFiles := func(extra map[string]string) map[string]*mock.MockFileData {
		files := map[string]*mock.MockFileData{}
		for p, c := range map[string]string{
			"/etc/ssh/sshd_config":                  macos27SshdConfig,
			"/etc/ssh/crypto.conf":                  macos27CryptoConf,
			"/etc/ssh/sshd_config.d/100-macos.conf": "UsePAM yes\nAcceptEnv LANG LC_*\n",
		} {
			files[p] = &mock.MockFileData{Path: p, Content: c}
		}
		for p, c := range extra {
			files[p] = &mock.MockFileData{Path: p, Content: c}
		}
		return files
	}

	t.Run("resolved by sshd -T as root", func(t *testing.T) {
		runtime := sshdMockRuntime(t, macosPlatform, map[string]*mock.Command{
			sshdEffectiveConfigCommand: {Command: sshdEffectiveConfigCommand, Stdout: macos27SshdT},
		}, macosFiles(nil))
		raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
		require.NoError(t, err)
		config := raw.(*mqlSshdConfig)

		ciphers := config.GetCiphers()
		require.NoError(t, ciphers.Error)
		assert.Equal(t, []any{"aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com", "aes128-ctr", "aes192-ctr", "aes256-ctr"}, ciphers.Data)
		macs := config.GetMacs()
		require.NoError(t, macs.Error)
		assert.Len(t, macs.Data, 10)
		assert.Contains(t, macs.Data, "hmac-sha1")
		assert.Contains(t, macs.Data, "umac-64@openssh.com")
		kexs := config.GetKexs()
		require.NoError(t, kexs.Error)
		assert.Equal(t, "ecdh-sha2-nistp256", kexs.Data[0])
		assert.Contains(t, kexs.Data, "ecdh-sha2-nistp521")
		// Not set in the configuration: still null.
		hostkeyalgorithms := config.GetHostkeyalgorithms()
		require.NoError(t, hostkeyalgorithms.Error)
		assert.Nil(t, hostkeyalgorithms.Data)
	})

	t.Run("error when sshd -T cannot run as a non-root user", func(t *testing.T) {
		// Measured: macOS 27.2, `sshd -T` as admin exits 1.
		runtime := sshdMockRuntime(t, macosPlatform, map[string]*mock.Command{
			sshdEffectiveConfigCommand: {Command: sshdEffectiveConfigCommand, Stderr: "sshd: no hostkeys available -- exiting.\n", ExitStatus: 1},
		}, macosFiles(nil))
		raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
		require.NoError(t, err)
		config := raw.(*mqlSshdConfig)

		macs := config.GetMacs()
		require.ErrorContains(t, macs.Error, `MACs "^hmac-sha2-256-etm@openssh.com,hmac-sha2-256" modifies the default list of sshd`)
		require.ErrorContains(t, macs.Error, "no hostkeys available")
		assert.Nil(t, macs.Data)
		assert.Error(t, config.GetCiphers().Error)
		assert.Error(t, config.GetKexs().Error)
	})

	t.Run("a replacement list is read from the file", func(t *testing.T) {
		// Synthetic: a replacement list needs no sshd -T, so a failing one
		// does not matter.
		runtime := sshdMockRuntime(t, linuxPlatform, map[string]*mock.Command{
			sshdEffectiveConfigCommand: {Command: sshdEffectiveConfigCommand, Stderr: "sshd: no hostkeys available -- exiting.\n", ExitStatus: 1},
		}, map[string]*mock.MockFileData{
			"/etc/ssh/sshd_config": {Path: "/etc/ssh/sshd_config", Content: "Ciphers aes256-gcm@openssh.com,aes128-ctr\nHostKeyAlgorithms ssh-ed25519\n"},
		})
		raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
		require.NoError(t, err)
		config := raw.(*mqlSshdConfig)

		ciphers := config.GetCiphers()
		require.NoError(t, ciphers.Error)
		assert.Equal(t, []any{"aes256-gcm@openssh.com", "aes128-ctr"}, ciphers.Data)
		hostkeyalgorithms := config.GetHostkeyalgorithms()
		require.NoError(t, hostkeyalgorithms.Error)
		assert.Equal(t, []any{"ssh-ed25519"}, hostkeyalgorithms.Data)
	})

	t.Run("appended and removed entries", func(t *testing.T) {
		// Synthetic: + and - on Linux; the sshd -T lines are the shape
		// OpenSSH 9.2 prints, trimmed.
		runtime := sshdMockRuntime(t, linuxPlatform, map[string]*mock.Command{
			sshdEffectiveConfigCommand: {Command: sshdEffectiveConfigCommand, Stdout: "ciphers chacha20-poly1305@openssh.com,aes128-ctr,aes256-ctr,3des-cbc\nhostkeyalgorithms ssh-ed25519,rsa-sha2-512\n"},
		}, map[string]*mock.MockFileData{
			"/etc/ssh/sshd_config": {Path: "/etc/ssh/sshd_config", Content: "Ciphers +3des-cbc\nHostKeyAlgorithms -ecdsa-sha2-*\n"},
		})
		raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
		require.NoError(t, err)
		config := raw.(*mqlSshdConfig)

		ciphers := config.GetCiphers()
		require.NoError(t, ciphers.Error)
		assert.Equal(t, []any{"chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-ctr", "3des-cbc"}, ciphers.Data)
		hostkeyalgorithms := config.GetHostkeyalgorithms()
		require.NoError(t, hostkeyalgorithms.Error)
		assert.Equal(t, []any{"ssh-ed25519", "rsa-sha2-512"}, hostkeyalgorithms.Data)
	})

	t.Run("error when this connection cannot run sshd -T", func(t *testing.T) {
		// Synthetic: an image scan; without structured errors the effective
		// view is an empty map, which must not read as an empty list.
		withStructuredErrors(t, false)
		conn, err := mock.New(0, &inventory.Asset{Platform: macosPlatform}, mock.WithData(&mock.TomlData{Files: macosFiles(nil)}))
		require.NoError(t, err)
		runtime := &plugin.Runtime{Connection: &noCommandConnection{Connection: conn}, Resources: &syncx.Map[plugin.Resource]{}}
		raw, err := CreateResource(runtime, ResourceSshdConfig, nil)
		require.NoError(t, err)
		macs := raw.(*mqlSshdConfig).GetMacs()
		require.ErrorContains(t, macs.Error, "sshd -T did not report it")
		assert.Nil(t, macs.Data)
	})
}
