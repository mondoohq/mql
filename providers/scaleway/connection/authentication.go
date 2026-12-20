// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	OPTION_ACCESS_KEY      = "access-key"
	OPTION_SECRET_KEY      = "secret-key"
	OPTION_ORGANIZATION_ID = "organization-id"
	OPTION_PROJECT_ID      = "project-id"
	OPTION_ZONES           = "zones"
	OPTION_REGIONS         = "regions"

	// The environment variables the Scaleway CLI, SDKs, and Terraform
	// provider read.
	SCW_ACCESS_KEY_VAR      = "SCW_ACCESS_KEY"
	SCW_SECRET_KEY_VAR      = "SCW_SECRET_KEY" // #nosec G101 -- variable name, not a value
	SCW_ORGANIZATION_ID_VAR = "SCW_DEFAULT_ORGANIZATION_ID"
	SCW_PROJECT_ID_VAR      = "SCW_DEFAULT_PROJECT_ID"
	SCW_API_URL_VAR         = "SCW_API_URL"
	SCW_S3_ENDPOINT_VAR     = "SCW_S3_ENDPOINT"
	// SCW_ZONES and SCW_REGIONS restrict the zones and regions queried. They
	// are specific to this provider.
	SCW_ZONES_VAR   = "SCW_ZONES"
	SCW_REGIONS_VAR = "SCW_REGIONS"
)

// Credentials holds what the connection authenticates with.
type Credentials struct {
	AccessKey      string
	SecretKey      string
	OrganizationID string
	ProjectID      string
}

// GetCredentials resolves the credentials. The SCW_* environment variables
// are read first; a password credential on the inventory config (user =
// access key, secret = secret key) and the connection options override them.
func GetCredentials(conf *inventory.Config) Credentials {
	c := Credentials{
		AccessKey:      os.Getenv(SCW_ACCESS_KEY_VAR),
		SecretKey:      os.Getenv(SCW_SECRET_KEY_VAR),
		OrganizationID: os.Getenv(SCW_ORGANIZATION_ID_VAR),
		ProjectID:      os.Getenv(SCW_PROJECT_ID_VAR),
	}

	for _, cred := range conf.Credentials {
		if cred.Type != vault.CredentialType_password {
			log.Warn().Str("credential-type", cred.Type.String()).Msg("scaleway> unsupported credential type")
			continue
		}
		if cred.User != "" {
			c.AccessKey = cred.User
		}
		if len(cred.Secret) != 0 {
			c.SecretKey = string(cred.Secret)
		}
	}
	if v := AssetOption(conf, OPTION_ORGANIZATION_ID); v != "" {
		c.OrganizationID = v
	}
	if v := AssetOption(conf, OPTION_PROJECT_ID); v != "" {
		c.ProjectID = v
	}
	return c
}

// GetZones returns the zones the connection is restricted to, or nil for
// every zone.
func GetZones(conf *inventory.Config) []string {
	raw := os.Getenv(SCW_ZONES_VAR)
	if v := AssetOption(conf, OPTION_ZONES); v != "" {
		raw = v
	}
	return splitList(raw)
}

// GetRegions returns the regions the connection is restricted to, or nil for
// every region.
func GetRegions(conf *inventory.Config) []string {
	raw := os.Getenv(SCW_REGIONS_VAR)
	if v := AssetOption(conf, OPTION_REGIONS); v != "" {
		raw = v
	}
	return splitList(raw)
}

// AssetOption returns a connection option, or "" when unset.
func AssetOption(conf *inventory.Config, key string) string {
	if conf == nil || conf.Options == nil {
		return ""
	}
	return conf.Options[key]
}

func splitList(raw string) []string {
	var out []string
	for p := range strings.SplitSeq(raw, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
