// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sshd

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
)

func TestSSHParser(t *testing.T) {
	raw, err := os.ReadFile("./testdata/sshd_config")
	require.NoError(t, err)

	sshParams, err := ParseBlocks("./testdata/sshd_config", string(raw))
	if err != nil {
		t.Fatalf("cannot request file %v", err)
	}

	assert.NotNil(t, sshParams, "params are not nil")

	// check result for multiple host-keys
	assert.Equal(t, "/etc/ssh/ssh_host_rsa_key,/etc/ssh/ssh_host_ecdsa_key,/etc/ssh/ssh_host_ed25519_key", sshParams[0].Params["HostKey"])
	assert.Equal(t, "yes", sshParams[0].Params["X11Forwarding"])
	assert.Equal(t, "60", sshParams[0].Params["LoginGraceTime"])
}

func TestSSHParseCaseInsensitive(t *testing.T) {
	raw, err := os.ReadFile("./testdata/case_insensitive")
	require.NoError(t, err)

	sshParams, err := ParseBlocks("./testdata/case_insensitive", string(raw))
	if err != nil {
		t.Fatalf("cannot request file %v", err)
	}

	assert.NotNil(t, sshParams, "params are not nil")

	assert.Equal(t, "22", sshParams[0].Params["Port"])
	assert.Equal(t, "any", sshParams[0].Params["AddressFamily"])
	assert.Equal(t, "0.0.0.0", sshParams[0].Params["ListenAddress"])
}

func TestSSHParseWithGlob(t *testing.T) {
	// Test that glob patterns in Include directives are expanded correctly
	// and that each file maintains its own context

	fileContent := func(path string) (string, error) {
		content, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		return string(content), nil
	}

	globExpand := func(glob string) ([]string, error) {
		// For this test we handle the known patterns explicitly.
		var paths []string
		switch glob {
		case "conf.d/*.conf":
			paths = []string{
				"./testdata/conf.d/01_mondoo.conf",
				"./testdata/conf.d/02_security.conf",
			}
		case "subdir/01_*.conf":
			paths = []string{"./testdata/subdir/01_custom.conf"}
		case "subdir/02_*.conf":
			paths = []string{"./testdata/subdir/02_additional.conf"}
		case "./testdata/sshd_config_with_include":
			paths = []string{"./testdata/sshd_config_with_include"}
		default:
			if _, err := os.Stat(glob); err == nil {
				paths = []string{glob}
			}
		}
		return paths, nil
	}

	blocks, err := ParseBlocksWithGlob("./testdata/sshd_config_with_include", fileContent, globExpand)
	require.NoError(t, err)
	assert.NotNil(t, blocks)

	// Verify that we have blocks from multiple files
	// The main file should have blocks, and included files should also contribute
	assert.Greater(t, len(blocks), 0, "should have at least one block")

	// Check that params from included files are present
	// Find the default block (empty criteria)
	var defaultBlock *MatchBlock
	for _, block := range blocks {
		if block.Criteria == "" {
			defaultBlock = block
			break
		}
	}
	require.NotNil(t, defaultBlock, "should have a default block")

	// Verify params from main file
	assert.Equal(t, "22", defaultBlock.Params["Port"])
	assert.Equal(t, "any", defaultBlock.Params["AddressFamily"])
	assert.Equal(t, "yes", defaultBlock.Params["UsePAM"])
	assert.Equal(t, "yes", defaultBlock.Params["X11Forwarding"])

	// Verify params from included files (conf.d/*.conf)
	assert.Equal(t, "no", defaultBlock.Params["PermitRootLogin"])
	assert.Equal(t, "yes", defaultBlock.Params["PasswordAuthentication"])
	assert.Equal(t, "3", defaultBlock.Params["MaxAuthTries"])
	assert.Equal(t, "30", defaultBlock.Params["LoginGraceTime"])

	// Verify params from subdirectory files
	assert.Contains(t, defaultBlock.Params["Ciphers"], "aes256-gcm@openssh.com")
	assert.Contains(t, defaultBlock.Params["MACs"], "hmac-sha2-256-etm@openssh.com")

	// Verify that blocks have correct file paths in their context
	// Check that we have blocks from different files
	filePaths := make(map[string]bool)
	for _, block := range blocks {
		filePaths[block.Context.Path] = true
	}

	// Should have blocks from main file and included files
	assert.Greater(t, len(filePaths), 1, "should have blocks from multiple files")

	// Verify Match blocks from included files
	var sftpBlock *MatchBlock
	var adminBlock *MatchBlock
	for _, block := range blocks {
		if block.Criteria == "Group sftp-users" {
			sftpBlock = block
		}
		if block.Criteria == "User admin" {
			adminBlock = block
		}
	}

	require.NotNil(t, sftpBlock, "should have sftp-users match block")
	assert.Equal(t, "no", sftpBlock.Params["AllowTcpForwarding"])
	assert.Contains(t, sftpBlock.Context.Path, "01_mondoo.conf")

	require.NotNil(t, adminBlock, "should have admin user match block")
	assert.Equal(t, "yes", adminBlock.Params["PermitRootLogin"])
	assert.Equal(t, "no", adminBlock.Params["PasswordAuthentication"])
	assert.Contains(t, adminBlock.Context.Path, "02_security.conf")
}

func TestSSHParseIncludeInsideMatchBlock(t *testing.T) {
	// Test edge case: Include directive inside a Match block
	// The included file has a different Match block - both should be present
	// This verifies that Match blocks from included files are always added
	// to the global map, regardless of where the Include directive appears.

	fileContent := func(path string) (string, error) {
		content, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		return string(content), nil
	}

	globExpand := func(glob string) ([]string, error) {
		// Handle the nested include file
		if glob == "match_include_nested.conf" {
			return []string{"./testdata/match_include_nested.conf"}, nil
		}
		// For other paths, check if file exists
		if _, err := os.Stat(glob); err == nil {
			return []string{glob}, nil
		}
		return []string{glob}, nil
	}

	mainConfigPath := "./testdata/match_include_main.conf"
	blocks, err := ParseBlocksWithGlob(mainConfigPath, fileContent, globExpand)
	require.NoError(t, err)
	assert.NotNil(t, blocks)

	// Find both Match blocks
	var specialBlock *MatchBlock
	var adminBlock *MatchBlock
	var defaultBlock *MatchBlock

	for _, block := range blocks {
		switch block.Criteria {
		case "Group special":
			specialBlock = block
		case "User admin":
			adminBlock = block
		case "":
			defaultBlock = block
		}
	}

	// Verify default block exists
	require.NotNil(t, defaultBlock, "should have default block")
	assert.Equal(t, "22", defaultBlock.Params["Port"])

	// Verify the Match block containing the Include exists
	require.NotNil(t, specialBlock, "should have 'Group special' match block")
	assert.Equal(t, "30", specialBlock.Params["ClientAliveInterval"])

	// Verify the Match block from the included file exists (this is the edge case)
	// Before the fix, this block would be filtered out because Include was inside
	// a Match block with different criteria.
	require.NotNil(t, adminBlock, "should have 'User admin' match block from included file")
	assert.Equal(t, "yes", adminBlock.Params["PermitRootLogin"])
	assert.Equal(t, "no", adminBlock.Params["PasswordAuthentication"])
	assert.Contains(t, adminBlock.Context.Path, "match_include_nested.conf")
}

// TestSSHKeywordsCoverSshdT checks that every keyword `sshd -T` prints is
// canonicalized, so that keywords written in any case land under one key.
func TestSSHKeywordsCoverSshdT(t *testing.T) {
	// Measured: `sshd -T` on ubuntu:26.10 (OpenSSH_10.5p1), 2026-12-04. It
	// prints keywords in their canonical case.
	openssh105 := strings.Fields(`
	AcceptEnv AddressFamily AllowAgentForwarding
	AllowStreamLocalForwarding AllowTcpForwarding AuthenticationMethods
	AuthorizedKeysCommand AuthorizedKeysCommandUser AuthorizedKeysFile
	AuthorizedPrincipalsCommand AuthorizedPrincipalsCommandUser
	AuthorizedPrincipalsFile Banner CASignatureAlgorithms ChannelTimeout
	ChrootDirectory Ciphers ClientAliveCountMax ClientAliveInterval
	Compression DebianBanner DisableForwarding ExposeAuthInfo
	FingerprintHash ForceCommand GatewayPorts HostbasedAcceptedAlgorithms
	HostbasedAuthentication HostbasedUsesNameFromPacketOnly HostKey
	HostKeyAgent HostKeyAlgorithms IgnoreRhosts IgnoreUserKnownHosts
	IPQoS KbdInteractiveAuthentication KexAlgorithms ListenAddress
	LoginGraceTime LogLevel Macs MaxAuthTries MaxSessions MaxStartups
	ModuliFile PAMServiceName PasswordAuthentication PermitEmptyPasswords
	PermitListen PermitOpen PermitRootLogin PermitTTY PermitTunnel
	PermitUserEnvironment PermitUserRC PerSourceMaxStartups
	PerSourceNetBlockSize PerSourcePenalties PerSourcePenaltyExemptList
	PidFile Port PrintLastLog PrintMotd PubkeyAcceptedAlgorithms
	PubkeyAuthentication PubkeyAuthOptions RefuseConnection RekeyLimit
	RequiredRSASize SecurityKeyProvider SshdAuthPath SshdSessionPath
	StreamLocalBindMask StreamLocalBindUnlink StrictModes Subsystem
	SyslogFacility TCPKeepAlive TrustedUserCAKeys UnusedConnectionTimeout
	UseDNS UsePAM VersionAddendum X11DisplayOffset X11Forwarding
	X11UseLocalhost XAuthLocation
`)
	for _, kw := range openssh105 {
		want := kw
		if kw == "Macs" {
			// sshd_config(5) spells it MACs, which is the established key.
			want = "MACs"
		}
		assert.Equal(t, want, SSH_Keywords[strings.ToLower(kw)], kw)
	}

	// Measured: keywords `sshd -T` printed on debian:bookworm (OpenSSH_9.2p1),
	// debian:trixie (10.0p2), ubuntu:22.04 (8.9p1), ubuntu:24.04 (9.6p1) or
	// ubuntu:26.04 but not on ubuntu:26.10, 2026-12-04. These versions print
	// keywords in lowercase; the canonical case is from sshd_config(5).
	older := map[string]string{
		"gssapiauthentication":          "GSSAPIAuthentication",
		"gssapicleanupcredentials":      "GSSAPICleanupCredentials",
		"gssapikexalgorithms":           "GSSAPIKexAlgorithms",
		"gssapikeyexchange":             "GSSAPIKeyExchange",
		"gssapistorecredentialsonrekey": "GSSAPIStoreCredentialsOnRekey",
		"gssapistrictacceptorcheck":     "GSSAPIStrictAcceptorCheck",
		"kerberosauthentication":        "KerberosAuthentication",
		"kerberosorlocalpasswd":         "KerberosOrLocalPasswd",
		"kerberosticketcleanup":         "KerberosTicketCleanup",
		"revokedkeys":                   "RevokedKeys",
	}
	for kw, want := range older {
		assert.Equal(t, want, SSH_Keywords[kw], kw)
	}
}

// sshd uses the first value it reads for a keyword, whatever its case.
func TestSSHParseKeywordCaseFirstMatchWins(t *testing.T) {
	files := map[string]string{
		"/etc/ssh/sshd_config":             "Include /etc/ssh/sshd_config.d/*.conf\nPubkeyAcceptedAlgorithms rsa-sha2-512\n",
		"/etc/ssh/sshd_config.d/05-x.conf": "pubkeyacceptedalgorithms ssh-ed25519\n",
	}
	fileContent := func(path string) (string, error) { return files[path], nil }
	globExpand := func(pattern string) ([]string, error) {
		if pattern == "/etc/ssh/sshd_config.d/*.conf" {
			return []string{"/etc/ssh/sshd_config.d/05-x.conf"}, nil
		}
		return []string{pattern}, nil
	}

	// Measured: `sshd -T -f` on this layout printed
	// "pubkeyacceptedalgorithms ssh-ed25519" on ubuntu:22.04 (OpenSSH_8.9p1)
	// and ubuntu:26.10 (OpenSSH_10.5p1), 2026-12-04.
	blocks, err := ParseBlocksWithGlob("/etc/ssh/sshd_config", fileContent, globExpand)
	require.NoError(t, err)
	params := blocks.Flatten()
	assert.Equal(t, "ssh-ed25519", params["PubkeyAcceptedAlgorithms"])
	assert.NotContains(t, params, "pubkeyacceptedalgorithms")

	// Synthetic: a keyword missing from SSH_Keywords, in two cases, merges
	// into the first one seen and keeps its value; no target showed this.
	blocks, err = ParseBlocks("/etc/ssh/sshd_config", "FutureKeyword first\nfuturekeyword second\nFUTUREKEYWORD third\n")
	require.NoError(t, err)
	params = blocks.Flatten()
	assert.Equal(t, map[string]any{"FutureKeyword": "first"}, params)
}

// Measured: what the scp file transport returned on Oracle Solaris 11.4.86
// for /etc/ssh/sshd_config.d, over plain SSH, before it could list
// directories. The Include was left out with a log warning, the drop-in that
// sets Ciphers aes128-cbc went missing, and sshd.config.ciphers.none(/cbc/)
// passed.
var errScpTransfer = errors.New("failed to read scp message header: failed to write scp replyOK reply: EOF")

func TestParseBlocksWithGlob_IncludeErrors(t *testing.T) {
	t.Run("include directory cannot be listed", func(t *testing.T) {
		fileContent, _ := debianIncludeFixture(nil)
		globExpand := func(glob string) ([]string, error) {
			if glob == "/etc/ssh/sshd_config.d/*.conf" {
				return nil, errScpTransfer
			}
			return []string{glob}, nil
		}
		_, err := ParseBlocksWithGlob("/etc/ssh/sshd_config", fileContent, globExpand)
		assert.ErrorIs(t, err, errScpTransfer)
	})

	t.Run("included file cannot be read", func(t *testing.T) {
		fileContent, globExpand := debianIncludeFixture(errScpTransfer)
		_, err := ParseBlocksWithGlob("/etc/ssh/sshd_config", fileContent, globExpand)
		assert.ErrorIs(t, err, errScpTransfer)
	})

	// Synthetic: a literal Include of a file that does not exist, which sshd
	// skips; the file resource reports it as not found.
	t.Run("included file is missing", func(t *testing.T) {
		fileContent := func(path string) (string, error) {
			if path == "/etc/ssh/sshd_config" {
				return "Include /etc/ssh/extra.conf\nMaxSessions 64\n", nil
			}
			return "", resources.NotFoundError{Resource: "file", ID: path}
		}
		globExpand := func(glob string) ([]string, error) { return []string{glob}, nil }
		blocks, err := ParseBlocksWithGlob("/etc/ssh/sshd_config", fileContent, globExpand)
		require.NoError(t, err)
		assert.Equal(t, "64", blocks.Flatten()["MaxSessions"])
	})

	// Synthetic: an included file with a line the parser rejects (an
	// unterminated quote) is still left out, as before.
	t.Run("included file has a bad line", func(t *testing.T) {
		fileContent := func(path string) (string, error) {
			if path == "/etc/ssh/sshd_config" {
				return "Include /etc/ssh/extra.conf\nMaxSessions 64\n", nil
			}
			return "Banner \"/etc/issue\n", nil
		}
		globExpand := func(glob string) ([]string, error) { return []string{glob}, nil }
		blocks, err := ParseBlocksWithGlob("/etc/ssh/sshd_config", fileContent, globExpand)
		require.NoError(t, err)
		assert.Equal(t, "64", blocks.Flatten()["MaxSessions"])
	})
}

func TestParseBlocksQuotedValues(t *testing.T) {
	// Measured: OpenSSH 10.2p1 on Ubuntu 26.04.1 arm64, 2026-12-23. `sshd -T`
	// prints `permitrootlogin no`, `ciphers aes256-ctr,aes128-ctr`,
	// `macs hmac-sha2-512`, `banner /etc/issue net`, `x11forwarding no`,
	// `maxauthtries 3`, the groups `a` and `dd staff`, and the subsystem line
	// with its quotes.
	content := `PermitRootLogin "no"
Ciphers "aes256-ctr,aes128-ctr"
MACs="hmac-sha2-512"
Banner "/etc/issue net"
X11Forwarding "no"
AllowGroups a "dd staff"
MaxAuthTries = 3
Subsystem sftp /usr/lib/x -f "AUTH LOG"
Match User "bob"
 PermitRootLogin "yes"
`
	blocks, err := ParseBlocks("/etc/ssh/sshd_config", content)
	require.NoError(t, err)
	assert.Equal(t, map[string]any{
		"PermitRootLogin": "no",
		"Ciphers":         "aes256-ctr,aes128-ctr",
		"MACs":            "hmac-sha2-512",
		"Banner":          "/etc/issue net",
		"X11Forwarding":   "no",
		"AllowGroups":     `a "dd staff"`,
		"MaxAuthTries":    "3",
		"Subsystem":       `sftp /usr/lib/x -f "AUTH LOG"`,
		"Match":           `User "bob"`,
	}, blocks.Flatten())
	require.Len(t, blocks, 2)
	assert.Equal(t, "yes", blocks[1].Params["PermitRootLogin"])

	// Synthetic: a quoted time, quoted list members, a single group with a
	// blank, and an unterminated quote; no target showed these.
	assert.Equal(t, "120", paramValue("LoginGraceTime", `"2m"`))
	assert.Equal(t, "alice bob", paramValue("AllowUsers", `"alice" 'bob'`))
	assert.Equal(t, `"dd staff"`, paramValue("AllowGroups", `"dd staff"`))
	assert.Equal(t, `"no`, paramValue("PermitRootLogin", `"no`))

	// Synthetic: a quote and a backslash inside an argument with a blank.
	value := paramValue("AllowGroups", `a "b \"c\" d\\"`)
	assert.Equal(t, `a "b \"c\" d\\"`, value)
	args, ok := argvSplit(value)
	require.True(t, ok)
	assert.Equal(t, []string{"a", `b "c" d\`}, args)
}

// The expected values are what sshd -T (OpenSSH 10.5) reports for each
// configuration.
func TestFlattenMatchAll(t *testing.T) {
	const root = "/etc/ssh/sshd_config"
	flatten := func(t *testing.T, main, included string) map[string]any {
		return parseInMemory(t, map[string]string{root: main, "/inc.conf": included}, root).Flatten()
	}

	for name, header := range map[string]string{
		"plain":       "Match all",
		"other case":  "match ALL",
		"quoted":      `Match "all"`,
		"and comment": "Match all # end of the block",
	} {
		t.Run("ends a conditional block: "+name, func(t *testing.T) {
			params := flatten(t, "Match User bob\n  X11Forwarding yes\n"+header+"\nPermitRootLogin yes\n", "")
			assert.Equal(t, "yes", params["PermitRootLogin"])
			assert.NotContains(t, params, "X11Forwarding")
		})
	}

	t.Run("overrides the global value", func(t *testing.T) {
		params := flatten(t, "PermitRootLogin no\nAllowUsers alice\nMatch all\nPermitRootLogin yes\nAllowUsers bob\n", "")
		assert.Equal(t, "yes", params["PermitRootLogin"])
		assert.Equal(t, "bob", params["AllowUsers"])
	})

	t.Run("in an included file overrides a later global value", func(t *testing.T) {
		params := flatten(t, "Include /inc.conf\nPermitRootLogin no\n", "Match all\nPermitRootLogin yes\n")
		assert.Equal(t, "yes", params["PermitRootLogin"])
	})

	t.Run("applies to a file included below it", func(t *testing.T) {
		params := flatten(t, "Match User bob\nMatch all\nInclude /inc.conf\n", "PermitRootLogin yes\n")
		assert.Equal(t, "yes", params["PermitRootLogin"])
	})

	t.Run("in a file included by a conditional block stays in that block", func(t *testing.T) {
		blocks := parseInMemory(t, map[string]string{
			root:        "Match User bob\nInclude /inc.conf\n",
			"/inc.conf": "Match all\nPermitRootLogin yes\n",
		}, root)
		assert.NotContains(t, blocks.Flatten(), "PermitRootLogin")
		require.Len(t, blocks, 2)
		assert.Equal(t, "User bob", blocks[1].Criteria)
		assert.Equal(t, "yes", blocks[1].Params["PermitRootLogin"])
	})

	t.Run("keeps its own block", func(t *testing.T) {
		blocks := parseInMemory(t, map[string]string{root: "Match all\nPermitRootLogin yes\n"}, root)
		require.Len(t, blocks, 2)
		assert.Equal(t, "all", blocks[1].Criteria)
		assert.Equal(t, "yes", blocks[1].Params["PermitRootLogin"])
		assert.Equal(t, "all", blocks.Flatten()["Match"])
	})
}
