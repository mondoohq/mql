// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package eos

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func usersByName(cfg string) map[string]LocalUser {
	res := map[string]LocalUser{}
	for _, u := range ParseUsers(cfg) {
		res[u.Name] = u
	}
	return res
}

func TestParseUsers(t *testing.T) {
	// Synthetic: the common rendering, one account with a primary key and one
	// with nopassword; no target showed this.
	users := usersByName(`!
username admin privilege 15 role network-admin secret sha512 $6$salt$hash
username admin ssh-key ssh-rsa AAAAB3Nza admin@host
username backup privilege 15 nopassword
!
`)
	require.Len(t, users, 2)
	assert.Equal(t, LocalUser{
		Name: "admin", Privilege: "15", Role: "network-admin",
		SecretFormat: "sha512", Secret: "$6$salt$hash",
		SSHKey: "ssh-rsa AAAAB3Nza admin@host",
	}, users["admin"])
	assert.Equal(t, LocalUser{Name: "backup", Privilege: "15", NoPassword: true}, users["backup"])
}

func TestParseUsers_ShellBeforePassword(t *testing.T) {
	// Synthetic: `shell <path>` sits between role and password, the order
	// Arista's AVD templates emit to match the device; no target showed this.
	// A fixed-order pattern read these accounts as no secret and no nopassword.
	users := usersByName(`username ops privilege 15 role network-admin shell /bin/bash secret sha512 $6$s$h
username svc privilege 1 shell /sbin/nologin nopassword
`)
	assert.Equal(t, "network-admin", users["ops"].Role)
	assert.Equal(t, "sha512", users["ops"].SecretFormat)
	assert.Equal(t, "$6$s$h", users["ops"].Secret)
	assert.True(t, users["svc"].NoPassword)
	assert.Equal(t, "1", users["svc"].Privilege)
}

func TestParseUsers_KeyAttributedToItsOwnAccount(t *testing.T) {
	// Synthetic: an account followed by another account's key line, where the
	// other account carries no privilege keyword; no target showed this. The
	// key belongs to bob only, and alice has none.
	users := usersByName(`username alice privilege 15 role network-admin nopassword
username bob ssh-key ssh-ed25519 AAAAC3Nz bob@host
username bob secret sha512 $6$b$h
`)
	require.Len(t, users, 2)
	assert.Empty(t, users["alice"].SSHKey)
	assert.Equal(t, "ssh-ed25519 AAAAC3Nz bob@host", users["bob"].SSHKey)
	assert.Equal(t, "$6$b$h", users["bob"].Secret)
	assert.Empty(t, users["bob"].Privilege)
}

func TestParseUsers_SecondaryKeyDoesNotReplacePrimary(t *testing.T) {
	// Synthetic: `ssh-key secondary` adds a second key to the account; no
	// target showed this.
	users := usersByName(`username admin privilege 15 nopassword
username admin ssh-key ssh-rsa PRIMARY
username admin ssh-key secondary ssh-rsa SECONDARY
`)
	assert.Equal(t, "ssh-rsa PRIMARY", users["admin"].SSHKey)
	assert.Equal(t, []string{"ssh-rsa SECONDARY"}, users["admin"].SecondarySSHKeys)
}

func TestParseUsers_SecondaryKeysKeepConfigOrder(t *testing.T) {
	// Synthetic: two secondary keys with comments, and a bare `ssh-key
	// secondary` with no key; no target showed this.
	users := usersByName(`username admin ssh-key secondary ssh-ed25519 AAAA one@host
username admin ssh-key secondary
username admin ssh-key secondary ssh-rsa BBBB two@host
`)
	assert.Empty(t, users["admin"].SSHKey)
	assert.Equal(t, []string{"ssh-ed25519 AAAA one@host", "ssh-rsa BBBB two@host"}, users["admin"].SecondarySSHKeys)
}

func TestParseUsers_IgnoresBannerAndSubmodeLines(t *testing.T) {
	// Synthetic: a banner quoting a username line, read through StripBanners
	// as the resource does, and an indented sub-mode line; no target showed
	// this.
	cfg := StripBanners("banner login\n" +
		"username ghost privilege 15 nopassword\n" +
		"EOF\n" +
		"!\n" +
		"management api models\n" +
		"   username nested privilege 15\n" +
		"!\n" +
		"username real privilege 1 secret 5 $1$x$y\n")
	users := usersByName(cfg)
	require.Len(t, users, 1)
	assert.Equal(t, "5", users["real"].SecretFormat)
	assert.False(t, users["real"].NoPassword)
}
