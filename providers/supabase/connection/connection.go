// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"os"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// apiBaseURL is the root of the Supabase Management API.
const apiBaseURL = "https://api.supabase.com"

// Option keys a discovered child asset carries in its connection config.
const (
	OptionOrganization = "organization"
	OptionOrgSlug      = "orgSlug"
	OptionProjectRef   = "projectRef"
)

type SupabaseConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	token   string
	baseURL string
	client  *http.Client
}

// TokenFromEnv returns the access token from the environment, or the empty
// string when none is set.
func TokenFromEnv() string {
	return os.Getenv("SUPABASE_ACCESS_TOKEN")
}

func NewSupabaseConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*SupabaseConnection, error) {
	conn := &SupabaseConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		baseURL:    apiBaseURL,
		client:     &http.Client{Timeout: 60 * time.Second},
	}

	token := TokenFromEnv()
	for _, cred := range conf.Credentials {
		if cred.Type == vault.CredentialType_password && len(cred.Secret) > 0 {
			token = string(cred.Secret)
		}
	}
	if token == "" {
		return nil, errors.New("a Supabase access token is required (set SUPABASE_ACCESS_TOKEN or use --token)")
	}
	conn.token = token

	return conn, nil
}

func (c *SupabaseConnection) Name() string {
	return "supabase"
}

func (c *SupabaseConnection) Asset() *inventory.Asset {
	return c.asset
}

// OrganizationFilter returns the organization slug the connection is scoped
// to, either from the --organization flag or from a discovered child asset. It
// is the empty string when every organization the token reaches is in scope.
func (c *SupabaseConnection) OrganizationFilter() string {
	if org := c.option(OptionOrgSlug); org != "" {
		return org
	}
	return c.option(OptionOrganization)
}

// ProjectFilter returns the project ref a discovered project asset is scoped
// to, or the empty string when every project in scope is.
func (c *SupabaseConnection) ProjectFilter() string {
	return c.option(OptionProjectRef)
}

func (c *SupabaseConnection) option(key string) string {
	if c.Conf == nil || c.Conf.Options == nil {
		return ""
	}
	return c.Conf.Options[key]
}
