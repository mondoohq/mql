// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"fmt"
	"sort"
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestParseCLI(t *testing.T) {
	tests := []struct {
		name        string
		flags       map[string]string
		wantCreds   []string          // "<tag>=<secret>", sorted
		wantOptions map[string]string // exact, so a secret in the options fails
	}{
		{
			// Synthetic: the access token keeps its untagged shape.
			name:        "token only",
			flags:       map[string]string{"token": "at"},
			wantCreds:   []string{"=at"},
			wantOptions: map[string]string{},
		},
		{
			// Synthetic: a confidential app's refresh grant.
			name:        "refresh token, app key, app secret",
			flags:       map[string]string{"refresh-token": "rt", "app-key": "key", "app-secret": "secret"},
			wantCreds:   []string{"app-secret=secret", "refresh-token=rt"},
			wantOptions: map[string]string{"app-key": "key"},
		},
		{
			// Synthetic: a PKCE grant has no app secret.
			name:        "refresh token and app key",
			flags:       map[string]string{"refresh-token": "rt", "app-key": "key"},
			wantCreds:   []string{"refresh-token=rt"},
			wantOptions: map[string]string{"app-key": "key"},
		},
		{
			// Synthetic: every flag at once.
			name:        "all flags",
			flags:       map[string]string{"token": "at", "refresh-token": "rt", "app-key": "key", "app-secret": "secret"},
			wantCreds:   []string{"=at", "app-secret=secret", "refresh-token=rt"},
			wantOptions: map[string]string{"app-key": "key"},
		},
		{
			// Synthetic: empty flag values add nothing.
			name:        "empty values",
			flags:       map[string]string{"token": "", "refresh-token": "", "app-key": "", "app-secret": ""},
			wantOptions: map[string]string{},
		},
	}

	s := Init()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			flags := map[string]*llx.Primitive{}
			for k, v := range tc.flags {
				flags[k] = llx.StringPrimitive(v)
			}
			res, err := s.ParseCLI(&plugin.ParseCLIReq{Connector: "dropbox", Flags: flags})
			if err != nil {
				t.Fatal(err)
			}
			conf := res.Asset.Connections[0]

			var creds []string
			for _, c := range conf.Credentials {
				if c.Type != vault.CredentialType_password {
					t.Fatalf("credential type %v, want password", c.Type)
				}
				creds = append(creds, c.User+"="+string(c.Secret))
			}
			sort.Strings(creds)
			if fmt.Sprint(creds) != fmt.Sprint(tc.wantCreds) {
				t.Fatalf("credentials: got %v, want %v", creds, tc.wantCreds)
			}
			if fmt.Sprint(conf.Options) != fmt.Sprint(tc.wantOptions) {
				t.Fatalf("options: got %v, want %v", conf.Options, tc.wantOptions)
			}
		})
	}
}
