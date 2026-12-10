// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strconv"

	"github.com/jackc/pgx/v5/pgtype"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// pgVersion12 is the first PostgreSQL release whose pg_stat_ssl names the
// client certificate column client_dn and adds client_serial and issuer_dn.
// YSQL is based on PostgreSQL 11 before YugabyteDB 2025.1 and on 15 since.
const pgVersion12 = 120000

// ysqlStatsAccessQuery reports the server version and whether the session
// sees the TLS state and client of every backend. Without superuser or
// membership in pg_read_all_stats, pg_stat_activity hides the client of other
// roles' backends and pg_stat_ssl their TLS columns.
const ysqlStatsAccessQuery = `SELECT current_setting('server_version_num')::int,
	current_setting('is_superuser') = 'on' OR pg_catalog.pg_has_role('pg_read_all_stats', 'MEMBER')`

// sslConnectionsQuery lists the client backends in pg_stat_ssl. Background
// processes have no client port and parallel workers are left out by backend
// type, so each row is one client connection.
func sslConnectionsQuery(serverVersionNum int) string {
	clientDn, clientSerial, issuerDn := "s.client_dn", "s.client_serial::text", "s.issuer_dn"
	if serverVersionNum != 0 && serverVersionNum < pgVersion12 {
		// Before 12, clientdn is an empty string when the client sent no
		// certificate; 12 and later report NULL.
		clientDn, clientSerial, issuerDn = "NULLIF(s.clientdn, '')", "NULL::text", "NULL::text"
	}
	return `SELECT s.pid, s.ssl, s.version, s.cipher, s.bits, ` +
		clientDn + `, ` + clientSerial + `, ` + issuerDn + `,
		 a.usename, a.datname, host(a.client_addr), a.application_name
		 FROM pg_catalog.pg_stat_ssl s
		 JOIN pg_catalog.pg_stat_activity a ON a.pid = s.pid
		 WHERE a.client_port IS NOT NULL AND a.backend_type IN ('client backend', 'walsender')
		 ORDER BY s.pid`
}

// ysqlSSLConnectionRow is one row of sslConnectionsQuery.
type ysqlSSLConnectionRow struct {
	pid             int64
	ssl             pgtype.Bool
	version         pgtype.Text
	cipher          pgtype.Text
	bits            pgtype.Int8
	clientDn        pgtype.Text
	clientSerial    pgtype.Text
	issuerDn        pgtype.Text
	user            pgtype.Text
	database        pgtype.Text
	clientAddress   pgtype.Text
	applicationName pgtype.Text
}

func textData(v pgtype.Text) *llx.RawData {
	if !v.Valid {
		return llx.NilData
	}
	return llx.StringData(v.String)
}

// sslConnectionArgs maps a row to the yugabyte.ysql.sslConnection fields. A
// NULL column stays null: the TLS columns of a cleartext connection, the
// certificate columns when the client sent none, the address of a
// Unix-domain socket.
func sslConnectionArgs(row ysqlSSLConnectionRow) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":            llx.StringData("yugabyte.ysql.sslConnection/" + strconv.FormatInt(row.pid, 10)),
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

type mqlYugabyteYsqlSslConnectionInternal struct {
	userName     string
	databaseName string
}

func (r *mqlYugabyteYsql) sslConnections() ([]any, error) {
	rows, err := ysqlQuery(r.MqlRuntime, ysqlStatsAccessQuery)
	if err != nil {
		return nil, err
	}
	var version int
	var canReadAll bool
	for rows.Next() {
		if err := rows.Scan(&version, &canReadAll); err != nil {
			rows.Close()
			return nil, err
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// A role that only sees its own connections would report a partial list
	// as the whole, hiding the cleartext clients this list exists to find.
	// The field is new, so the refusal is an error whatever StructuredErrors
	// says.
	if !canReadAll {
		return nil, llx.Forbidden(errors.New("pg_stat_ssl shows other roles' connections only to superusers and members of pg_read_all_stats"),
			llx.WithPermissions("pg_read_all_stats"))
	}

	rows, err = ysqlQuery(r.MqlRuntime, sslConnectionsQuery(version))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []any{}
	for rows.Next() {
		var row ysqlSSLConnectionRow
		var pid int32
		if err := rows.Scan(&pid, &row.ssl, &row.version, &row.cipher, &row.bits,
			&row.clientDn, &row.clientSerial, &row.issuerDn,
			&row.user, &row.database, &row.clientAddress, &row.applicationName); err != nil {
			return nil, err
		}
		row.pid = int64(pid)
		res, err := CreateResource(r.MqlRuntime, "yugabyte.ysql.sslConnection", sslConnectionArgs(row))
		if err != nil {
			return nil, err
		}
		conn := res.(*mqlYugabyteYsqlSslConnection)
		conn.userName = row.user.String
		conn.databaseName = row.database.String
		list = append(list, res)
	}
	return list, rows.Err()
}

func (r *mqlYugabyteYsqlSslConnection) user() (*mqlYugabyteYsqlRole, error) {
	if r.userName == "" {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveRole(r.MqlRuntime, r.userName, &r.User)
}

func (r *mqlYugabyteYsqlSslConnection) database() (*mqlYugabyteYsqlDatabase, error) {
	if r.databaseName == "" {
		r.Database.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveDatabase(r.MqlRuntime, r.databaseName, &r.Database)
}
