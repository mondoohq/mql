// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sshclient

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func osContent(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}

func osGlob(p string) ([]string, error) { return filepath.Glob(p) }

func TestParseConfig(t *testing.T) {
	root := filepath.Join("testdata", "home", ".ssh", "config")
	cfg, err := Parse(root, filepath.Join("testdata", "home"), osContent, osGlob)
	require.NoError(t, err)

	// The settings before any block, then the blocks in the order ssh reads
	// them, with the included file's block where its Include line is.
	assert.Equal(t, map[string]string{"serveraliveinterval": "30"}, cfg.Global())
	require.Len(t, cfg.Blocks, 6)
	kinds := []string{}
	for _, b := range cfg.Blocks[1:] {
		kinds = append(kinds, b.Kind+" "+b.Criteria)
	}
	assert.Equal(t, []string{
		"Host build-01",
		"Host bastion prod-db",
		"Host *.internal !bastion",
		"Host prod-db",
		`Match host build-* exec "true"`,
	}, kinds)

	assert.Equal(t, []string{"bastion", "prod-db"}, cfg.Blocks[2].Patterns)
	assert.Equal(t, "admin", cfg.Blocks[2].Params["user"])
	assert.Equal(t, "no", cfg.Blocks[3].Params["stricthostkeychecking"])
	// A second block for the same host is a separate block, at its own line.
	assert.Equal(t, "other", cfg.Blocks[4].Params["user"])
	assert.NotEqual(t, cfg.Blocks[2].Line, cfg.Blocks[4].Line)
	assert.Equal(t, filepath.Join("testdata", "home", ".ssh", "config.d", "work"), cfg.Blocks[1].Path)

	assert.Equal(t, []string{"build-01", "bastion", "prod-db"}, cfg.LiteralHosts())
	assert.Equal(t, []string{root, filepath.Join("testdata", "home", ".ssh", "config.d", "work")}, cfg.Files)
}

func TestIncludeCycleAndTilde(t *testing.T) {
	files := map[string]string{
		"/home/a/.ssh/config": "Include ~/.ssh/extra\nHost one\n",
		"/home/a/.ssh/extra":  "Include config\nHost two\n",
	}
	content := func(p string) (string, error) { return files[p], nil }
	glob := func(p string) ([]string, error) { return []string{p}, nil }
	cfg, err := Parse("/home/a/.ssh/config", "/home/a", content, glob)
	require.NoError(t, err)
	assert.Equal(t, []string{"two", "one"}, cfg.LiteralHosts())
}

func TestParseKnownHosts(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "home", ".ssh", "known_hosts"))
	require.NoError(t, err)
	res := ParseKnownHosts(string(b))

	require.Len(t, res.Entries, 5)
	assert.Equal(t, 1, res.Unreadable, "a damaged line is counted, not fatal")

	assert.Equal(t, []string{"github.com"}, res.Entries[0].Hosts)
	assert.Equal(t, "ssh-ed25519", res.Entries[0].KeyType)
	assert.True(t, res.Entries[1].Hashed)
	assert.Empty(t, res.Entries[1].Hosts)
	assert.Equal(t, []string{"[git.example.com]:2222", "10.0.0.7"}, res.Entries[2].Hosts)
	assert.Equal(t, "deploy key", res.Entries[2].Comment)
	assert.Equal(t, "cert-authority", res.Entries[3].Marker)
	assert.Equal(t, "revoked", res.Entries[4].Marker)
	assert.Equal(t, 5, res.Entries[4].Line)
}

func TestWindowsPaths(t *testing.T) {
	files := map[string]string{
		`C:\Users\alice\.ssh\config`: "Include extra\nInclude ~/.ssh/more\nInclude C:\\ProgramData\\ssh\\shared\nHost one\n",
		`C:\Users\alice\.ssh\extra`:  "Host two\n",
		`C:\Users\alice\.ssh\more`:   "Host three\n",
		`C:\ProgramData\ssh\shared`:  "Host four\n",
	}
	content := func(p string) (string, error) { return files[p], nil }
	glob := func(p string) ([]string, error) { return []string{p}, nil }
	root := `C:\Users\alice\.ssh\config`
	cfg, err := Parse(root, HomeOf(root), content, glob)
	require.NoError(t, err)
	assert.Equal(t, []string{"two", "three", "four", "one"}, cfg.LiteralHosts())
	assert.Equal(t, `C:\Users\alice`, HomeOf(root))
	assert.Equal(t, "", HomeOf(`C:\ProgramData\ssh\ssh_config`))
	assert.Equal(t, "/home/a", HomeOf("/home/a/.ssh/config"))
	assert.True(t, IsWindowsPath(`C:\x`))
	assert.True(t, IsWindowsPath(`\\server\share`))
	assert.False(t, IsWindowsPath("/etc/ssh/ssh_config"))
}

// Measured: SLES 15.5 to 16.1 and Leap 15.6 to 16.1, OpenSSH 8.4p1 to 10.3p1,
// 2026-12-05. `ssh -G -F <file> anyhost` printed `stricthostkeychecking true`:
// the line after the Include is global, not part of the included Host block.
func TestIncludeKeepsTheIncludingBlock(t *testing.T) {
	files := map[string]string{
		"/root/g02/leak/inc.conf":   "Host inc-only\n    User incuser\n",
		"/root/g02/leak/ssh_config": "Include /root/g02/leak/inc.conf\nStrictHostKeyChecking yes\nHost other\n    Port 2201\n",
	}
	content := func(p string) (string, error) { return files[p], nil }
	glob := func(p string) ([]string, error) { return []string{p}, nil }
	cfg, err := Parse("/root/g02/leak/ssh_config", "", content, glob)
	require.NoError(t, err)

	assert.Equal(t, map[string]string{"stricthostkeychecking": "yes"}, cfg.Global())
	require.Len(t, cfg.Blocks, 3)
	assert.Equal(t, "inc-only", cfg.Blocks[1].Criteria)
	assert.Equal(t, map[string]string{"user": "incuser"}, cfg.Blocks[1].Params)
	assert.Equal(t, map[string]string{"port": "2201"}, cfg.Blocks[2].Params)
}

// Synthetic: an Include inside a Host block; no target showed this. The
// included file's first lines belong to the including block, the lines after
// the Include line return to it after the included file opened its own.
func TestIncludeInsideABlock(t *testing.T) {
	files := map[string]string{
		"/etc/ssh/ssh_config": "Host outer\n  Include inner.conf\n  User outeruser\n",
		"/etc/ssh/inner.conf": "Port 2222\nHost inner\n  User inneruser\n",
	}
	content := func(p string) (string, error) { return files[p], nil }
	glob := func(p string) ([]string, error) { return []string{p}, nil }
	cfg, err := Parse("/etc/ssh/ssh_config", "", content, glob)
	require.NoError(t, err)

	require.Len(t, cfg.Blocks, 3)
	assert.Equal(t, map[string]string{"port": "2222", "user": "outeruser"}, cfg.Blocks[1].Params)
	assert.Equal(t, map[string]string{"user": "inneruser"}, cfg.Blocks[2].Params)
}

// Measured: SLES 16.1, OpenSSH 10.3p1, 2026-12-05. The vendor file
// /usr/etc/ssh/ssh_config includes /etc/ssh/ssh_config.d/*.conf (here a test
// drop-in) and then /usr/etc/ssh/ssh_config.d/*.conf. `ssh -G bastion` printed
// `forwardagent no`, `ciphers aes256-ctr,aes128-ctr`, `user mqlbast`,
// `port 2222`; `ssh -G mqlprod` printed `port 2200`.
func TestParseSles161VendorConfig(t *testing.T) {
	root := filepath.Join("testdata", "sles161")
	content := func(p string) (string, error) { return osContent(filepath.Join(root, p)) }
	glob := func(p string) ([]string, error) {
		matches, err := filepath.Glob(filepath.Join(root, p))
		for i := range matches {
			matches[i] = strings.TrimPrefix(matches[i], root)
		}
		return matches, err
	}
	cfg, err := Parse("/usr/etc/ssh/ssh_config", "", content, glob)
	require.NoError(t, err)

	assert.Equal(t, []string{
		"/usr/etc/ssh/ssh_config",
		"/etc/ssh/ssh_config.d/50-mqltest.conf",
		"/usr/etc/ssh/ssh_config.d/50-suse.conf",
		"/etc/crypto-policies/back-ends/openssh.config",
	}, cfg.Files)
	g := cfg.Global()
	assert.Equal(t, "no", g["forwardagent"])
	assert.Equal(t, "aes256-ctr,aes128-ctr", g["ciphers"])

	byCriteria := map[string]*Block{}
	for _, b := range cfg.Blocks[1:] {
		byCriteria[b.Criteria] = b
	}
	require.Contains(t, byCriteria, "bastion *.mql.internal !jump.mql.internal")
	assert.Equal(t, "mqlbast", byCriteria["bastion *.mql.internal !jump.mql.internal"].Params["user"])
	assert.Equal(t, "2222", byCriteria["bastion *.mql.internal !jump.mql.internal"].Params["port"])
	require.Contains(t, byCriteria, "mqlprod")
	assert.Equal(t, "2200", byCriteria["mqlprod"].Params["port"])
	// The crypto policy is read inside the Match final block of 50-suse.conf.
	require.Contains(t, byCriteria, "final all")
	assert.Contains(t, byCriteria["final all"].Params["ciphers"], "aes256-gcm@openssh.com")
	require.Contains(t, byCriteria, "*")
	assert.Equal(t, "yes", byCriteria["*"].Params["forwardx11trusted"])
	assert.Equal(t, "/usr/etc/ssh/ssh_config", byCriteria["*"].Path)
}

// Measured: SLES 16.0, OpenSSH 10.0p2, 2026-12-05. `ssh-keygen -l -f` on each
// line of /etc/ssh/ssh_known_hosts accepted lines 2 to 6 and 10 and rejected
// `this line is garbage` (8) and `mqlhost9 ssh-ed25519 !!notbase64!!` (9).
func TestParseKnownHostsSles160(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "sles160", "ssh_known_hosts"))
	require.NoError(t, err)
	res := ParseKnownHosts(string(b))

	lines := []int{}
	for _, e := range res.Entries {
		lines = append(lines, e.Line)
	}
	assert.Equal(t, []int{2, 3, 4, 5, 6, 10}, lines)
	assert.Equal(t, 2, res.Unreadable)
}

// Synthetic: a key whose blob names another type than its type field; no
// target showed this. ssh rejects it with a type mismatch.
func TestParseKnownHostsTypeMismatch(t *testing.T) {
	res := ParseKnownHosts("host1 ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAILj01/NgSd+E8w0vq3MBNlCaEzZlrS1YGWI1CDyAAR54\n" +
		"host2 ssh-ed25519 AAAA\n")
	assert.Empty(t, res.Entries)
	assert.Equal(t, 2, res.Unreadable)
}

// ssh_config(5) adds up the values of IdentityFile, CertificateFile, the
// forwardings and SendEnv; every other keyword keeps its first value.
// Fails if the parser keeps only the first value of a cumulative keyword.
func TestCumulativeKeywords(t *testing.T) {
	parse := func(t *testing.T, files map[string]string) *Config {
		t.Helper()
		content := func(p string) (string, error) { return files[p], nil }
		glob := func(p string) ([]string, error) {
			if _, ok := files[p]; ok {
				return []string{p}, nil
			}
			return nil, nil
		}
		cfg, err := Parse("/etc/ssh/ssh_config", "", content, glob)
		require.NoError(t, err)
		return cfg
	}

	// Measured: /etc/ssh/ssh_config on Solaris 11.4.86 and 11.4.81, 2026-12-05
	// (configuration lines only).
	t.Run("SendEnv across lines", func(t *testing.T) {
		cfg := parse(t, map[string]string{
			"/etc/ssh/ssh_config": "SendEnv LANG\nSendEnv LC_*\nInclude /etc/ssh/ssh_config.d/*.conf\n",
		})
		assert.Equal(t, "LANG LC_*", cfg.Global()["sendenv"])
	})

	// Measured: /etc/ssh/ssh_config.d/100-macos.conf on macOS 27.2,
	// 2026-12-05: one line under Host *. Its value must not change.
	t.Run("several SendEnv names on one line", func(t *testing.T) {
		cfg := parse(t, map[string]string{
			"/etc/ssh/ssh_config": "Host *\n  SendEnv LANG LC_*\n",
		})
		require.Len(t, cfg.Blocks, 2)
		assert.Equal(t, "LANG LC_*", cfg.Blocks[1].Params["sendenv"])
	})

	// Synthetic: identities, forwardings and SendEnv removal in a Host block,
	// with one value from an included file; no target showed this.
	t.Run("a Host block with several identities and forwardings", func(t *testing.T) {
		cfg := parse(t, map[string]string{
			"/etc/ssh/ssh_config": "Host bastion\n" +
				"  IdentityFile ~/.ssh/id_ed25519\n" +
				"  User admin\n" +
				"  Include /etc/ssh/extra.conf\n" +
				"  IdentityFile ~/.ssh/id_rsa\n" +
				"  User other\n" +
				"  LocalForward 8080 127.0.0.1:80\n" +
				"  LocalForward 8443 127.0.0.1:443\n" +
				"  SendEnv LANG LC_* XMODIFIERS\n" +
				"  SendEnv -LC_*\n",
			"/etc/ssh/extra.conf": "CertificateFile ~/.ssh/id_ed25519-cert.pub\nIdentityFile ~/.ssh/id_ecdsa\n",
		})
		require.Len(t, cfg.Blocks, 2)
		params := cfg.Blocks[1].Params
		assert.Equal(t, "~/.ssh/id_ed25519,~/.ssh/id_ecdsa,~/.ssh/id_rsa", params["identityfile"])
		assert.Equal(t, "~/.ssh/id_ed25519-cert.pub", params["certificatefile"])
		assert.Equal(t, "8080 127.0.0.1:80,8443 127.0.0.1:443", params["localforward"])
		assert.Equal(t, "LANG XMODIFIERS", params["sendenv"])
		assert.Equal(t, "admin", params["user"])
	})
}
