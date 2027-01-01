// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

// Samba generates a self-signed LDAPS certificate with a negative serial
// number when it is provisioned, and Go 1.23 and later refuse to parse it,
// so the TLS handshake with a stock Samba domain controller fails. Keep the
// pre-1.23 parser behavior so the provider can connect and report the
// certificate.
//
//go:debug x509negativeserial=1

package main

import (
	"os"

	"go.mondoo.com/mql/cli/prof"
	"go.mondoo.com/mql/logger"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ldap/provider"
)

func main() {
	logger.CliCompactLogger(logger.LogOutputWriter)
	// MONDOO_PROVIDER_PROF exposes the pprof endpoints of this provider process.
	prof.InitProfilerFor("MONDOO_PROVIDER_PROF")
	plugin.Start(os.Args, provider.Init())
}
