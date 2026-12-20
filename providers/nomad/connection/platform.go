// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/nomad.json so the CLI and generated docs can list what
// the provider supports.
var Platforms = []*plugin.PlatformInfo{
	{Name: "nomad", Title: "HashiCorp Nomad", Family: []string{"nomad"}, Kind: []string{"api"}, Runtime: []string{"nomad"}},
}

// PlatformByName returns the catalog entry of the named platform, or nil.
func PlatformByName(name string) *plugin.PlatformInfo {
	for _, p := range Platforms {
		if p.Name == name {
			return p
		}
	}
	return nil
}

// Connection options
const (
	OptionAddress    = "address"
	OptionRegion     = "region"
	OptionNamespace  = "namespace"
	OptionCACert     = "ca-cert"
	OptionClientCert = "client-cert"
	OptionClientKey  = "client-key"
	OptionTLSServer  = "tls-server-name"
	OptionInsecure   = "insecure"
)

// Environment variables, the ones the Nomad CLI reads.
const (
	EnvAddress    = "NOMAD_ADDR"
	EnvToken      = "NOMAD_TOKEN"
	EnvRegion     = "NOMAD_REGION"
	EnvNamespace  = "NOMAD_NAMESPACE"
	EnvCACert     = "NOMAD_CACERT"
	EnvClientCert = "NOMAD_CLIENT_CERT"
	EnvClientKey  = "NOMAD_CLIENT_KEY"
	EnvTLSServer  = "NOMAD_TLS_SERVER_NAME"
	EnvSkipVerify = "NOMAD_SKIP_VERIFY"
)

const platformIDNomadAddress = "//platformid.api.mondoo.app/runtime/nomad/address/"

// NewNomadPlatform returns the platform of a Nomad cluster asset, built from
// its catalog entry.
func NewNomadPlatform(host, version string) *inventory.Platform {
	p := &inventory.Platform{
		Version:               version,
		TechnologyUrlSegments: []string{"saas", "nomad", host},
	}
	PlatformByName("nomad").Apply(p)
	return p
}

// NomadPlatformIDs returns the platform ids of a Nomad asset. Nomad reports no
// cluster ID through its HTTP API, so the asset is keyed by the address it was
// reached at, and by the region when the connection names one: a region of a
// federated cluster is an asset of its own.
func NomadPlatformIDs(host, region string) []string {
	id := platformIDNomadAddress + host
	if region != "" {
		id += "/region/" + region
	}
	return []string{id}
}
