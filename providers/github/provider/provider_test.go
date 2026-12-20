// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"maps"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/github/connection"
)

const testPEM = "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----"

func appFlags(extra map[string]*llx.Primitive) map[string]*llx.Primitive {
	flags := map[string]*llx.Primitive{
		connection.OPTION_APP_ID:              llx.StringPrimitive("123"),
		connection.OPTION_APP_INSTALLATION_ID: llx.StringPrimitive("456"),
	}
	maps.Copy(flags, extra)
	return flags
}

func TestParseCLI_AppPrivateKeyContentFlag(t *testing.T) {
	s := Init()
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: ConnectionType,
		Args:      []string{"org", "my-org"},
		Flags: appFlags(map[string]*llx.Primitive{
			connection.OPTION_APP_PRIVATE_KEY_CONTENT: llx.StringPrimitive(testPEM),
		}),
	})
	require.NoError(t, err)

	conf := res.Asset.Connections[0]
	// content must not leak into the path option
	assert.Empty(t, conf.Options[connection.OPTION_APP_PRIVATE_KEY])

	require.Len(t, conf.Credentials, 1)
	cred := conf.Credentials[0]
	assert.Equal(t, vault.CredentialType_private_key, cred.Type)
	assert.Equal(t, testPEM, string(cred.Secret))
}

func TestParseCLI_AppPrivateKeyContentEnv(t *testing.T) {
	t.Setenv("GITHUB_APP_PRIVATE_KEY", testPEM)

	s := Init()
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: ConnectionType,
		Args:      []string{"org", "my-org"},
		Flags:     appFlags(nil),
	})
	require.NoError(t, err)

	conf := res.Asset.Connections[0]
	assert.Empty(t, conf.Options[connection.OPTION_APP_PRIVATE_KEY])
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, vault.CredentialType_private_key, conf.Credentials[0].Type)
	assert.Equal(t, testPEM, string(conf.Credentials[0].Secret))
}

func TestParseCLI_AppPrivateKeyContentFlagBeatsEnv(t *testing.T) {
	t.Setenv("GITHUB_APP_PRIVATE_KEY", "env-key")

	s := Init()
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: ConnectionType,
		Args:      []string{"org", "my-org"},
		Flags: appFlags(map[string]*llx.Primitive{
			connection.OPTION_APP_PRIVATE_KEY_CONTENT: llx.StringPrimitive(testPEM),
		}),
	})
	require.NoError(t, err)

	conf := res.Asset.Connections[0]
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, testPEM, string(conf.Credentials[0].Secret))
}

func TestParseCLI_AppPrivateKeyPathStillWorks(t *testing.T) {
	s := Init()
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: ConnectionType,
		Args:      []string{"org", "my-org"},
		Flags: appFlags(map[string]*llx.Primitive{
			connection.OPTION_APP_PRIVATE_KEY: llx.StringPrimitive("/path/to/key.pem"),
		}),
	})
	require.NoError(t, err)

	conf := res.Asset.Connections[0]
	assert.Equal(t, "/path/to/key.pem", conf.Options[connection.OPTION_APP_PRIVATE_KEY])
	assert.Empty(t, conf.Credentials)
}

func TestTokenFromEnv(t *testing.T) {
	// Synthetic: the GitHub CLI's variable order per host kind (go-gh pkg/auth).
	all := map[string]string{
		"GH_TOKEN":                "gh",
		"GITHUB_TOKEN":            "github",
		"GH_ENTERPRISE_TOKEN":     "gh-enterprise",
		"GITHUB_ENTERPRISE_TOKEN": "github-enterprise",
	}
	tests := []struct {
		name          string
		env           map[string]string
		enterpriseURL string
		wantToken     string
		wantName      string
	}{
		{"github.com, none set", map[string]string{}, "", "", ""},
		{"github.com, GH_TOKEN first", all, "", "gh", "GH_TOKEN"},
		{"github.com, GITHUB_TOKEN", map[string]string{"GITHUB_TOKEN": "github", "GH_ENTERPRISE_TOKEN": "x"}, "", "github", "GITHUB_TOKEN"},
		{"github.com ignores enterprise tokens", map[string]string{"GH_ENTERPRISE_TOKEN": "x"}, "https://github.com", "", ""},
		{"tenancy uses GH_TOKEN", all, "https://api.acme.ghe.com", "gh", "GH_TOKEN"},
		{"enterprise server, GH_ENTERPRISE_TOKEN first", all, "https://github.example.com", "gh-enterprise", "GH_ENTERPRISE_TOKEN"},
		{"enterprise server, GITHUB_ENTERPRISE_TOKEN", map[string]string{"GITHUB_ENTERPRISE_TOKEN": "github-enterprise", "GITHUB_TOKEN": "github"}, "github.example.com", "github-enterprise", "GITHUB_ENTERPRISE_TOKEN"},
		{"enterprise server falls back to GITHUB_TOKEN", map[string]string{"GITHUB_TOKEN": "github", "GH_TOKEN": "gh"}, "https://github.example.com/api/v3", "github", "GITHUB_TOKEN"},
		{"enterprise server ignores GH_TOKEN", map[string]string{"GH_TOKEN": "gh"}, "https://github.example.com", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, name := tokenFromEnv(func(k string) string { return tt.env[k] }, tt.enterpriseURL)
			assert.Equal(t, tt.wantToken, token)
			assert.Equal(t, tt.wantName, name)
		})
	}
}
