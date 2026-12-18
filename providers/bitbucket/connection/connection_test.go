// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// The connection has to read an Access Token whether it arrives as the
// bearer credential ParseCLI now emits or as the bare password credential
// older inventories carry, and an API token only when an email rides
// on the credential. A dropped branch here fails auth with a misleading
// "credentials required" or, worse, sends the Access Token as an API token.
func TestNewBitbucketConnectionCredentialForms(t *testing.T) {
	for _, v := range []string{BITBUCKET_WORKSPACE_VAR, BITBUCKET_EMAIL_VAR, BITBUCKET_TOKEN_VAR, BITBUCKET_API_TOKEN_VAR} {
		t.Setenv(v, "")
	}
	cases := []struct {
		name         string
		cred         *vault.Credential
		wantToken    string
		wantUser     string
		wantPassword string
	}{
		{"bearer token", &vault.Credential{Type: vault.CredentialType_bearer, Secret: []byte("tok-bearer")}, "tok-bearer", "", ""},
		{"password credential without user is a token", vault.NewPasswordCredential("", "tok-legacy"), "tok-legacy", "", ""},
		{"password credential with user is an API token", vault.NewPasswordCredential("alice@example.com", "api-tok"), "", "alice@example.com", "api-tok"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := NewBitbucketConnection(1, &inventory.Asset{}, &inventory.Config{
				Options:     map[string]string{OPTION_WORKSPACE: "ws"},
				Credentials: []*vault.Credential{tc.cred},
			})
			if err != nil {
				t.Fatalf("NewBitbucketConnection: %v", err)
			}
			tr, ok := conn.client.httpClient.Transport.(*bitbucketAuthTransport)
			if !ok {
				t.Fatalf("transport is %T", conn.client.httpClient.Transport)
			}
			if tr.token != tc.wantToken || tr.email != tc.wantUser || tr.apiToken != tc.wantPassword {
				t.Fatalf("got token=%q email=%q apiToken=%q, want token=%q email=%q apiToken=%q",
					tr.token, tr.email, tr.apiToken, tc.wantToken, tc.wantUser, tc.wantPassword)
			}
		})
	}

	t.Run("no credential is an error", func(t *testing.T) {
		if _, err := NewBitbucketConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OPTION_WORKSPACE: "ws"}}); err == nil {
			t.Fatal("expected an error without credentials")
		}
	})
}
