// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/vault.json so the CLI and generated docs can list what
// the provider supports.
var Platforms = []*plugin.PlatformInfo{
	{Name: "vault", Title: "HashiCorp Vault", Family: []string{"vault"}, Kind: []string{"api"}, Runtime: []string{"vault"}},
}

// Connection options
const (
	OptionAddress   = "address"
	OptionNamespace = "namespace"
	OptionCACert    = "ca-cert"
	OptionInsecure  = "insecure"
)

// Environment variables, the ones the Vault CLI reads.
const (
	EnvAddress   = "VAULT_ADDR"
	EnvToken     = "VAULT_TOKEN"
	EnvNamespace = "VAULT_NAMESPACE"
	EnvCACert    = "VAULT_CACERT"
)

const platformIDVaultCluster = "//platformid.api.mondoo.app/runtime/vault/cluster/"

// NewVaultPlatform returns the platform for a Vault cluster asset.
func NewVaultPlatform(clusterKey, version string) *inventory.Platform {
	return &inventory.Platform{
		Name:                  "vault",
		Title:                 "HashiCorp Vault",
		Family:                []string{"vault"},
		Kind:                  "api",
		Runtime:               "vault",
		Version:               version,
		TechnologyUrlSegments: []string{"saas", "vault", clusterKey},
	}
}

// NewVaultClusterIdentifier returns the platform id of a Vault cluster.
func NewVaultClusterIdentifier(clusterKey string) string {
	return platformIDVaultCluster + clusterKey
}
