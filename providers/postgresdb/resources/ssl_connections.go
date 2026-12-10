// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5/pgtype"
	"go.mondoo.com/mql/llx"
)

// pgVersionStatSSL is the first release with pg_stat_ssl. PostgreSQL 12
// renamed its clientdn column to client_dn and added client_serial and
// issuer_dn.
const pgVersionStatSSL = 90500

// canReadAllStatsQuery reports whether the session sees the TLS state and
// client of every backend. Without superuser or membership in
// pg_read_all_stats (PostgreSQL 10+), pg_stat_activity hides the client of
// other roles' backends and pg_stat_ssl their TLS columns.
const canReadAllStatsQuery = `SELECT CASE
		WHEN current_setting('is_superuser') = 'on' THEN true
		WHEN current_setting('server_version_num')::int >= 100000
			THEN pg_has_role('pg_read_all_stats', 'MEMBER')
		ELSE false
	END`

// sslConnectionsQuery lists the client backends in pg_stat_ssl. Background
// processes have no client port, and on PostgreSQL 10 and later parallel
// workers are left out by backend type, so each row is one client connection.
func sslConnectionsQuery(serverVersionNum int) string {
	clientDn, clientSerial, issuerDn := "s.client_dn", "s.client_serial::text", "s.issuer_dn"
	if serverVersionNum != 0 && serverVersionNum < pgVersion12 {
		// Before 12, clientdn is an empty string when the client sent no
		// certificate; 12 and later report NULL.
		clientDn, clientSerial, issuerDn = "NULLIF(s.clientdn, '')", "NULL::text", "NULL::text"
	}
	filter := "a.client_port IS NOT NULL"
	if serverVersionNum == 0 || serverVersionNum >= pgVersion10 {
		filter += " AND a.backend_type IN ('client backend', 'walsender')"
	}
	return `SELECT s.pid, s.ssl, s.version, s.cipher, s.bits, ` +
		clientDn + `, ` + clientSerial + `, ` + issuerDn + `,
		 a.usename, host(a.client_addr), a.application_name
		 FROM pg_catalog.pg_stat_ssl s
		 JOIN pg_catalog.pg_stat_activity a ON a.pid = s.pid
		 WHERE ` + filter + `
		 ORDER BY s.pid`
}

// pgSSLConnectionRow is one row of sslConnectionsQuery.
type pgSSLConnectionRow struct {
	pid             int64
	ssl             pgtype.Bool
	version         pgtype.Text
	cipher          pgtype.Text
	bits            pgtype.Int8
	clientDn        pgtype.Text
	clientSerial    pgtype.Text
	issuerDn        pgtype.Text
	user            pgtype.Text
	clientAddress   pgtype.Text
	applicationName pgtype.Text
}

func textData(v pgtype.Text) *llx.RawData {
	if !v.Valid {
		return llx.NilData
	}
	return llx.StringData(v.String)
}

// sslConnectionArgs maps a row to the postgresdb.sslConnection fields. A
// NULL column stays null: the TLS columns of a cleartext connection, the
// certificate columns when the client sent none, the address of a
// Unix-domain socket.
func sslConnectionArgs(parentID string, row pgSSLConnectionRow) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":            llx.StringData(parentID + "/sslConnection/" + strconv.FormatInt(row.pid, 10)),
		"pid":             llx.IntData(row.pid),
		"version":         textData(row.version),
		"cipher":          textData(row.cipher),
		"clientDn":        textData(row.clientDn),
		"clientSerial":    textData(row.clientSerial),
		"issuerDn":        textData(row.issuerDn),
		"clientAddress":   textData(row.clientAddress),
		"applicationName": textData(row.applicationName),
	}
	if row.ssl.Valid {
		args["ssl"] = llx.BoolData(row.ssl.Bool)
	} else {
		args["ssl"] = llx.NilData
	}
	if row.bits.Valid {
		args["bits"] = llx.IntData(row.bits.Int64)
	} else {
		args["bits"] = llx.NilData
	}
	return args
}

func (r *mqlPostgresdbInstance) sslConnections() ([]any, error) {
	conn := pgConnection(r.MqlRuntime)
	version, err := conn.ServerVersionNum()
	if err != nil {
		return nil, err
	}
	if version < pgVersionStatSSL {
		return nil, llx.NotApplicable(errors.New("pg_stat_ssl requires PostgreSQL 9.5 or later"))
	}
	pool, err := pgPool(r.MqlRuntime, "")
	if err != nil {
		return nil, err
	}
	// A role that only sees its own connections would report a partial list
	// as the whole, hiding the cleartext clients this list exists to find.
	// The field is new, so the refusal is an error whatever StructuredErrors
	// says.
	var canReadAll bool
	if err := pool.QueryRow(pgContext(), canReadAllStatsQuery).Scan(&canReadAll); err != nil {
		return nil, err
	}
	if !canReadAll {
		return nil, llx.Forbidden(errors.New("pg_stat_ssl shows other roles' connections only to superusers and members of pg_read_all_stats"),
			llx.WithPermissions("pg_read_all_stats"))
	}
	rows, err := pool.Query(pgContext(), sslConnectionsQuery(version))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []any{}
	for rows.Next() {
		var row pgSSLConnectionRow
		var pid int32
		if err := rows.Scan(&pid, &row.ssl, &row.version, &row.cipher, &row.bits,
			&row.clientDn, &row.clientSerial, &row.issuerDn,
			&row.user, &row.clientAddress, &row.applicationName); err != nil {
			return nil, err
		}
		row.pid = int64(pid)
		res, err := CreateResource(r.MqlRuntime, "postgresdb.sslConnection", sslConnectionArgs(r.SystemIdentifier.Data, row))
		if err != nil {
			return nil, err
		}
		res.(*mqlPostgresdbSslConnection).cacheUser = row.user.String
		list = append(list, res)
	}
	return list, rows.Err()
}

func (r *mqlPostgresdbSslConnection) user() (*mqlPostgresdbRole, error) {
	return resolveRoleRef(r.MqlRuntime, r.cacheUser, &r.User)
}
