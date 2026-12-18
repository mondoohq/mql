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
	// Logging in with an auth method instead of a token. The secrets (AppRole
	// secret ID, JWT) travel as the password credential, never as options.
	OptionAuthMethod = "auth-method"
	OptionAuthMount  = "auth-mount"
	OptionRole       = "role"
	OptionJWTFile    = "jwt-file"
)

// Environment variables, the ones the Vault CLI reads.
const (
	EnvAddress    = "VAULT_ADDR"
	EnvToken      = "VAULT_TOKEN"
	EnvNamespace  = "VAULT_NAMESPACE"
	EnvCACert     = "VAULT_CACERT"
	EnvSkipVerify = "VAULT_SKIP_VERIFY"
)

const (
	platformIDVaultCluster = "//platformid.api.mondoo.app/runtime/vault/cluster/"
	platformIDVaultAddress = "//platformid.api.mondoo.app/runtime/vault/address/"
)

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

// VaultPlatformIDs returns the platform ids of a Vault asset.
//
// The address id is always there. A sealed server reports no cluster id, so
// it is what keeps a sealed scan on the same asset as the scans made while
// the cluster was unsealed. The cluster id, when known, puts two addresses of
// one cluster on one asset.
//
// A namespace reads its own mounts, auth methods and policies, so it is a
// separate asset: both ids carry it.
func VaultPlatformIDs(clusterID, host, namespace string) []string {
	suffix := ""
	if namespace != "" {
		suffix = "/namespace/" + namespace
	}
	ids := []string{}
	if clusterID != "" {
		ids = append(ids, platformIDVaultCluster+clusterID+suffix)
	}
	return append(ids, platformIDVaultAddress+host+suffix)
}
