// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/mongodbatlas/connection"
)

// clearEnv unsets the credential variables and points the OS config
// directory at an empty temp dir, so no real atlas CLI config is read. It
// returns the path of the atlas CLI config.toml in that dir.
func clearEnv(t *testing.T) string {
	for _, k := range []string{
		"MONGODB_ATLAS_ORG_ID", "MONGODB_ATLAS_PROJECT_ID",
		"MONGODB_ATLAS_PUBLIC_KEY", "MONGODB_ATLAS_PRIVATE_KEY",
		"MONGODB_ATLAS_PUBLIC_API_KEY", "MONGODB_ATLAS_PRIVATE_API_KEY",
		"MONGODB_ATLAS_CLIENT_ID", "MONGODB_ATLAS_CLIENT_SECRET",
		"MCLI_ORG_ID", "MCLI_PROJECT_ID", "MCLI_PUBLIC_API_KEY", "MCLI_PRIVATE_API_KEY",
		"MCLI_CLIENT_ID", "MCLI_CLIENT_SECRET",
		"MONGODB_ATLAS_PROFILE", "MCLI_PROFILE",
	} {
		t.Setenv(k, "")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("AppData", filepath.Join(home, "AppData"))
	dir, err := os.UserConfigDir()
	require.NoError(t, err)
	return filepath.Join(dir, "atlascli", "config.toml")
}

func writeFile(t *testing.T, path, content string) {
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func credByUser(creds []*vault.Credential, user string) *vault.Credential {
	for _, c := range creds {
		if c.User == user {
			return c
		}
	}
	return nil
}

func TestParseCLI_OrgPlaneWithApiKey(t *testing.T) {
	clearEnv(t)
	s := &Service{Service: plugin.NewService()}

	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "mongodbatlas",
		Flags: map[string]*llx.Primitive{
			"org-id":      llx.StringPrimitive("org-123"),
			"public-key":  llx.StringPrimitive("pub-abc"),
			"private-key": llx.StringPrimitive("priv-xyz"),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]

	assert.Equal(t, connection.PlaneOrg, conf.Options[connection.OptionPlane])
	assert.Equal(t, "org-123", conf.Options[connection.OptionOrgID])
	assert.Equal(t, "pub-abc", conf.Options[connection.OptionPublicKey])

	priv := credByUser(conf.Credentials, connection.CredentialPrivateKey)
	require.NotNil(t, priv, "private key credential should be present")
	assert.Equal(t, "priv-xyz", string(priv.Secret))
}

func TestParseCLI_ProjectPlaneWithServiceAccount(t *testing.T) {
	clearEnv(t)
	s := &Service{Service: plugin.NewService()}

	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "mongodbatlas",
		Flags: map[string]*llx.Primitive{
			"project-id":    llx.StringPrimitive("proj-456"),
			"client-id":     llx.StringPrimitive("client-abc"),
			"client-secret": llx.StringPrimitive("secret-xyz"),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]

	// A project id scopes to a single project.
	assert.Equal(t, connection.PlaneProject, conf.Options[connection.OptionPlane])
	assert.Equal(t, "proj-456", conf.Options[connection.OptionProjectID])

	secret := credByUser(conf.Credentials, connection.CredentialClientSecret)
	require.NotNil(t, secret, "client secret credential should be present")
	assert.Equal(t, "secret-xyz", string(secret.Secret))
}

func TestParseCLI_VendorEnvNames(t *testing.T) {
	clearEnv(t)
	t.Setenv("MCLI_ORG_ID", "org-mcli")
	t.Setenv("MONGODB_ATLAS_PUBLIC_API_KEY", "public-cli")
	t.Setenv("MCLI_PRIVATE_API_KEY", "private-mcli")
	s := &Service{Service: plugin.NewService()}

	res, err := s.ParseCLI(&plugin.ParseCLIReq{Connector: "mongodbatlas"})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, "org-mcli", conf.Options[connection.OptionOrgID])
	assert.Equal(t, "public-cli", conf.Options[connection.OptionPublicKey])
	priv := credByUser(conf.Credentials, connection.CredentialPrivateKey)
	require.NotNil(t, priv)
	assert.Equal(t, "private-mcli", string(priv.Secret))
}

// Synthetic: atlas CLI profiles with secrets in the file (no keyring).
const atlasCLIConfig = `
[default]
  public_api_key = "public-default"
  private_api_key = "private-default"
  org_id = "org-default"

[qa]
  client_id = "client-qa"
  client_secret = "secret-qa"
  ops_manager_url = "https://cloud-qa.mongodb.com/"
`

func TestParseCLI_AtlasCLIProfile(t *testing.T) {
	path := clearEnv(t)
	writeFile(t, path, atlasCLIConfig)
	s := &Service{Service: plugin.NewService()}

	res, err := s.ParseCLI(&plugin.ParseCLIReq{Connector: "mongodbatlas"})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, "public-default", conf.Options[connection.OptionPublicKey])
	assert.Equal(t, "org-default", conf.Options[connection.OptionOrgID])
	_, hasBaseURL := conf.Options[connection.OptionBaseURL]
	assert.False(t, hasBaseURL)

	res, err = s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "mongodbatlas",
		Flags:     map[string]*llx.Primitive{"profile": llx.StringPrimitive("qa")},
	})
	require.NoError(t, err)
	conf = res.Asset.Connections[0]
	assert.Equal(t, "client-qa", conf.Options[connection.OptionClientID])
	// The profile's secret goes only to the profile's own host.
	assert.Equal(t, "https://cloud-qa.mongodb.com", conf.Options[connection.OptionBaseURL])

	_, err = s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "mongodbatlas",
		Flags:     map[string]*llx.Primitive{"profile": llx.StringPrimitive("missing")},
	})
	assert.ErrorContains(t, err, `profile "missing" not found`)
}

func TestParseCLI_FlagsBeatAtlasCLIProfile(t *testing.T) {
	path := clearEnv(t)
	writeFile(t, path, atlasCLIConfig)
	s := &Service{Service: plugin.NewService()}

	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "mongodbatlas",
		Flags: map[string]*llx.Primitive{
			"profile":     llx.StringPrimitive("qa"),
			"public-key":  llx.StringPrimitive("public-flag"),
			"private-key": llx.StringPrimitive("private-flag"),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, "public-flag", conf.Options[connection.OptionPublicKey])
	// Flag credentials never pick up the profile's host or org.
	_, hasBaseURL := conf.Options[connection.OptionBaseURL]
	assert.False(t, hasBaseURL)
	assert.Empty(t, conf.Options[connection.OptionClientID])
	assert.Empty(t, conf.Options[connection.OptionOrgID])
	assert.Len(t, conf.Credentials, 1)
}
