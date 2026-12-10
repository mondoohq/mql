// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func text(s string) pgtype.Text { return pgtype.Text{String: s, Valid: true} }

func TestSSLConnectionsQuery(t *testing.T) {
	// Synthetic: column names per release, from the pg_stat_ssl docs of 9.6, 11, and 12;
	// each was run live on that release.
	pg17 := sslConnectionsQuery(170004)
	assert.Contains(t, pg17, "s.client_dn,")
	assert.Contains(t, pg17, "s.client_serial::text")
	assert.Contains(t, pg17, "s.issuer_dn")
	assert.Contains(t, pg17, "a.backend_type IN ('client backend', 'walsender')")

	// Measured: postgres:11 and postgres:9.6 in Docker, 2026-12-09. clientdn
	// read "" for a connection without a client certificate.
	pg11 := sslConnectionsQuery(110022)
	assert.Contains(t, pg11, "NULLIF(s.clientdn, ''),")
	assert.NotContains(t, pg11, "client_serial")
	assert.NotContains(t, pg11, "issuer_dn")
	assert.Contains(t, pg11, "backend_type")

	pg96 := sslConnectionsQuery(90624)
	assert.Contains(t, pg96, "NULLIF(s.clientdn, ''),")
	assert.NotContains(t, pg96, "backend_type")
	assert.Contains(t, pg96, "a.client_port IS NOT NULL")

	// An unknown version gets the current columns, so the query reports the
	// real error instead of a silent fallback.
	assert.Equal(t, pg17, sslConnectionsQuery(0))
}

func TestSSLConnectionArgs(t *testing.T) {
	t.Run("TLS connection without a client certificate", func(t *testing.T) {
		// Measured: postgres:18 in Docker (OpenSSL 3.5), psql sslmode=require, 2026-12-09.
		// pg_stat_ssl reported NULL client_dn, client_serial, and issuer_dn.
		args := sslConnectionArgs("7581964021384625431", pgSSLConnectionRow{
			pid:             102,
			ssl:             pgtype.Bool{Bool: true, Valid: true},
			version:         text("TLSv1.3"),
			cipher:          text("TLS_AES_256_GCM_SHA384"),
			bits:            pgtype.Int8{Int64: 256, Valid: true},
			user:            text("postgres"),
			clientAddress:   text("127.0.0.1"),
			applicationName: text("psql"),
		})
		assert.Equal(t, "7581964021384625431/sslConnection/102", args["__id"].Value)
		assert.Equal(t, int64(102), args["pid"].Value)
		assert.Equal(t, true, args["ssl"].Value)
		assert.Equal(t, "TLSv1.3", args["version"].Value)
		assert.Equal(t, "TLS_AES_256_GCM_SHA384", args["cipher"].Value)
		assert.Equal(t, int64(256), args["bits"].Value)
		assert.Equal(t, "127.0.0.1", args["clientAddress"].Value)
		assert.Equal(t, "psql", args["applicationName"].Value)
		assert.Nil(t, args["clientDn"].Value)
		assert.Nil(t, args["clientSerial"].Value)
		assert.Nil(t, args["issuerDn"].Value)
	})

	t.Run("plain connection", func(t *testing.T) {
		// Synthetic: a cleartext connection has ssl false and every TLS column NULL.
		args := sslConnectionArgs("1", pgSSLConnectionRow{
			pid:           7,
			ssl:           pgtype.Bool{Bool: false, Valid: true},
			user:          text("app"),
			clientAddress: text("10.0.0.5"),
		})
		assert.Equal(t, false, args["ssl"].Value)
		for _, k := range []string{"version", "cipher", "bits", "clientDn", "clientSerial", "issuerDn", "applicationName"} {
			assert.Nil(t, args[k].Value, k)
		}
	})

	t.Run("client certificate", func(t *testing.T) {
		// Synthetic: values in the shape the pg_stat_ssl docs give; no target used a client certificate.
		args := sslConnectionArgs("1", pgSSLConnectionRow{
			pid:          8,
			ssl:          pgtype.Bool{Bool: true, Valid: true},
			clientDn:     text("/CN=app"),
			clientSerial: text("1234567890"),
			issuerDn:     text("/CN=Example CA"),
		})
		assert.Equal(t, "/CN=app", args["clientDn"].Value)
		assert.Equal(t, "1234567890", args["clientSerial"].Value)
		assert.Equal(t, "/CN=Example CA", args["issuerDn"].Value)
	})

	t.Run("NULL ssl", func(t *testing.T) {
		// Synthetic: a NULL ssl column stays null instead of reading as false.
		args := sslConnectionArgs("1", pgSSLConnectionRow{pid: 9})
		assert.Equal(t, llx.NilData, args["ssl"])
	})
}
