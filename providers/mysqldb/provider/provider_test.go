// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Synthetic: command lines; no OIDC-enabled server was available.
func TestParseCLIOIDCToken(t *testing.T) {
	s := &Service{}
	parse := func(flags map[string]*llx.Primitive) (*plugin.ParseCLIRes, error) {
		return s.ParseCLI(&plugin.ParseCLIReq{Connector: "mysqldb", Args: []string{"db.example.com"}, Flags: flags})
	}

	res, err := parse(map[string]*llx.Primitive{
		"user":       llx.StringPrimitive("audit"),
		"oidc-token": llx.StringPrimitive("eyJ.test.jwt"),
	})
	if err != nil {
		t.Fatal(err)
	}
	creds := res.Asset.Connections[0].Credentials
	if len(creds) != 1 || creds[0].Type != vault.CredentialType_bearer || creds[0].User != "audit" || string(creds[0].Secret) != "eyJ.test.jwt" {
		t.Fatalf("credentials = %v, want one bearer credential for audit", creds)
	}
	if _, ok := res.Asset.Connections[0].Options["oidc-token"]; ok {
		t.Error("the token was stored as a plain connection option")
	}

	for name, extra := range map[string]*llx.Primitive{
		"password": llx.StringPrimitive("secret"),
		"ask-pass": llx.BoolPrimitive(true),
	} {
		if _, err := parse(map[string]*llx.Primitive{
			"user":       llx.StringPrimitive("audit"),
			"oidc-token": llx.StringPrimitive("eyJ.test.jwt"),
			name:         extra,
		}); err == nil {
			t.Errorf("--oidc-token with --%s: want an error", name)
		}
	}

	res, err = parse(map[string]*llx.Primitive{
		"user":     llx.StringPrimitive("audit"),
		"password": llx.StringPrimitive("secret"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if creds := res.Asset.Connections[0].Credentials; len(creds) != 1 || creds[0].Type != vault.CredentialType_password {
		t.Errorf("password login credentials = %v", creds)
	}
}
