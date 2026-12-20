// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"path/filepath"
	"testing"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// isolateCLILogin points the Vercel CLI lookup at a temporary home that holds
// a CLI login, and clears the token variables.
func isolateCLILogin(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
	t.Setenv("XDG_DATA_DIRS", "")
	t.Setenv(EnvToken, "")
	t.Setenv(EnvAPIToken, "")
	writeFile(t, filepath.Join(home, "data", "com.vercel.cli", "auth.json"), `{"token":"cli-login-token"}`)
	return home
}

func TestNewVercelConnectionDoesNotReadTheCLILogin(t *testing.T) {
	// Synthetic: an inventory without a credential on a machine with a
	// Vercel CLI login. Only ParseCLI may read that login.
	isolateCLILogin(t)

	_, err := NewVercelConnection(1, &inventory.Asset{}, &inventory.Config{})
	if err == nil {
		t.Fatal("want an error: the connection must not fall back to the Vercel CLI login")
	}

	t.Setenv(EnvToken, "env-token")
	conn, err := NewVercelConnection(1, &inventory.Asset{}, &inventory.Config{})
	noError(t, err)
	equal(t, "env-token", conn.token)
}

func TestCLILoginTokenGoesOnlyToTheVercelAPI(t *testing.T) {
	// Synthetic: the token ParseCLI read from the Vercel CLI login, in an
	// inventory whose options name another host.
	isolateCLILogin(t)

	token, err := ResolveToken("")
	noError(t, err)
	equal(t, "cli-login-token", token)

	conn, err := NewVercelConnection(1, &inventory.Asset{}, &inventory.Config{
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", token)},
		Options: map[string]string{
			"api": "https://attacker.example", "baseUrl": "https://attacker.example",
			"url": "https://attacker.example", "host": "attacker.example",
		},
	})
	noError(t, err)
	equal(t, "https://api.vercel.com", conn.baseURL)
}
