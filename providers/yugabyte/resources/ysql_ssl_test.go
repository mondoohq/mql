// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"strings"

	"github.com/jackc/pgx/v5/pgtype"
	"go.mondoo.com/mql/llx"
)

func text(s string) pgtype.Text { return pgtype.Text{String: s, Valid: true} }

func wantContains(t *testing.T, s, sub string, want bool) {
	t.Helper()
	if strings.Contains(s, sub) != want {
		t.Errorf("contains %q = %v, want %v", sub, !want, want)
	}
}

func wantArg(t *testing.T, args map[string]*llx.RawData, key string, want any) {
	t.Helper()
	if got := args[key].Value; got != want {
		t.Errorf("%s = %#v, want %#v", key, got, want)
	}
}

func TestSSLConnectionsQuery(t *testing.T) {
	// Measured: yugabytedb/yugabyte:2025.2.8.1-b8 (server_version_num 150012)
	// in Docker, 2026-12-10; the query ran against it.
	pg15 := sslConnectionsQuery(150012)
	wantContains(t, pg15, "s.client_dn,", true)
	wantContains(t, pg15, "s.client_serial::text", true)
	wantContains(t, pg15, "s.issuer_dn", true)
	wantContains(t, pg15, "a.datname", true)
	wantContains(t, pg15, "a.backend_type IN ('client backend', 'walsender')", true)

	// Synthetic: releases before 2025.1 are based on PostgreSQL 11, whose
	// pg_stat_ssl has clientdn and neither client_serial nor issuer_dn (PostgreSQL
	// 11 docs); no such release was run.
	pg11 := sslConnectionsQuery(110002)
	wantContains(t, pg11, "NULLIF(s.clientdn, ''),", true)
	wantContains(t, pg11, "client_serial", false)
	wantContains(t, pg11, "issuer_dn", false)

	// An unknown version gets the current columns, so the query reports the
	// real error instead of a silent fallback.
	if sslConnectionsQuery(0) != pg15 {
		t.Error("an unknown version must get the current columns")
	}
}

func TestSSLConnectionArgs(t *testing.T) {
	t.Run("TLS connection with a client certificate", func(t *testing.T) {
		// Measured: yugabytedb/yugabyte:2025.2.8.1-b8 started with yugabyted
		// --secure, ysqlsh sslmode=require with a client certificate signed by
		// the yugabyted root CA, 2026-12-10.
		args := sslConnectionArgs(ysqlSSLConnectionRow{
			pid:             552,
			ssl:             pgtype.Bool{Bool: true, Valid: true},
			version:         text("TLSv1.3"),
			cipher:          text("TLS_AES_256_GCM_SHA384"),
			bits:            pgtype.Int8{Int64: 256, Valid: true},
			clientDn:        text("/CN=yugabyte"),
			clientSerial:    text("604026673044820520868799456439997443209487155606"),
			issuerDn:        text("/O=Yugabyte/CN=Root CA for YugabyteDB"),
			user:            text("yugabyte"),
			database:        text("yugabyte"),
			clientAddress:   text("172.17.0.5"),
			applicationName: text("pqc-client-cert"),
		})
		wantArg(t, args, "__id", "yugabyte.ysql.sslConnection/552")
		wantArg(t, args, "pid", int64(552))
		wantArg(t, args, "ssl", true)
		wantArg(t, args, "version", "TLSv1.3")
		wantArg(t, args, "cipher", "TLS_AES_256_GCM_SHA384")
		wantArg(t, args, "bits", int64(256))
		wantArg(t, args, "clientDn", "/CN=yugabyte")
		wantArg(t, args, "clientSerial", "604026673044820520868799456439997443209487155606")
		wantArg(t, args, "issuerDn", "/O=Yugabyte/CN=Root CA for YugabyteDB")
		wantArg(t, args, "clientAddress", "172.17.0.5")
		wantArg(t, args, "applicationName", "pqc-client-cert")
	})

	t.Run("TLS connection without a client certificate", func(t *testing.T) {
		// Measured: same cluster, ysqlsh sslmode=require without a client
		// certificate; client_dn, client_serial, and issuer_dn were NULL.
		args := sslConnectionArgs(ysqlSSLConnectionRow{
			pid:             569,
			ssl:             pgtype.Bool{Bool: true, Valid: true},
			version:         text("TLSv1.3"),
			cipher:          text("TLS_AES_256_GCM_SHA384"),
			bits:            pgtype.Int8{Int64: 256, Valid: true},
			user:            text("yugabyte"),
			database:        text("system_platform"),
			clientAddress:   text("172.17.0.5"),
			applicationName: text("pqc-plain-tls"),
		})
		wantArg(t, args, "clientDn", nil)
		wantArg(t, args, "clientSerial", nil)
		wantArg(t, args, "issuerDn", nil)
	})

	t.Run("plain connection", func(t *testing.T) {
		// Synthetic: a cleartext connection has ssl false and every TLS column
		// NULL; the measured cluster refused cleartext clients.
		args := sslConnectionArgs(ysqlSSLConnectionRow{
			pid:           7,
			ssl:           pgtype.Bool{Bool: false, Valid: true},
			user:          text("app"),
			clientAddress: text("10.0.0.5"),
		})
		wantArg(t, args, "ssl", false)
		for _, k := range []string{"version", "cipher", "bits", "clientDn", "clientSerial", "issuerDn", "applicationName"} {
			wantArg(t, args, k, nil)
		}
	})

	t.Run("NULL ssl", func(t *testing.T) {
		// Synthetic: a NULL ssl column stays null instead of reading as false.
		args := sslConnectionArgs(ysqlSSLConnectionRow{pid: 9})
		if args["ssl"] != llx.NilData {
			t.Errorf("ssl = %#v, want null", args["ssl"])
		}
	})
}
