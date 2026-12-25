// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"database/sql"
	"fmt"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/clickhousedb/connection"
	"go.mondoo.com/mql/types"
)

func initClickhousedbInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	conn := clickhousedbConnection(runtime)
	db, err := conn.Client()
	if err != nil {
		return nil, nil, err
	}

	var version string
	if err := db.QueryRowContext(conn.Context(), `SELECT version()`).Scan(&version); err != nil {
		return nil, nil, fmt.Errorf("clickhousedb: cannot read version: %w", err)
	}

	args["__id"] = llx.StringData(connection.NewClickhousedbInstanceIdentifier(conn.ServerID()))
	args["version"] = llx.StringData(version)
	return args, nil, nil
}

// serverPort resolves one listener port through the getServerPort() function.
//
// ClickHouse does not expose its listeners in system.server_settings: that
// table covers the settings declared in the server's settings struct, and ports
// are read straight from the config XML. getServerPort() is the only route to
// the resolved value, and it throws rather than returning zero when the port is
// not configured -- "There is no port named tcp_port_secure" -- which is the
// normal state for a server with TLS switched off. That is reported as 0 here,
// since "not configured" is exactly what a caller asking for the port wants to
// be told. A refusal is an error, not a 0 (ADR 046).
func serverPort(ctx context.Context, db *sql.DB, name string) (port int64, known bool, err error) {
	var p uint16
	if err := db.QueryRowContext(ctx, `SELECT getServerPort(?)`, name).Scan(&p); err != nil {
		return failedPort(name, err)
	}
	return int64(p), true, nil
}

// failedPort interprets the error of a getServerPort call. A listener the
// server has not configured is port 0. A refused call is not: reading it as 0
// would make a server with a plaintext listener look TLS-only, and one with a
// TLS listener look like it has none. It is not known, or with structured
// errors the refusal.
func failedPort(name string, err error) (port int64, known bool, _ error) {
	if connection.IsUnknownPortError(err) {
		return 0, true, nil
	}
	if connection.IsPermissionError(err) {
		if !plugin.StructuredErrors() {
			return 0, false, nil
		}
		return 0, false, refusal(err, "getServerPort")
	}
	return 0, false, fmt.Errorf("clickhousedb: cannot read port %s: %w", name, err)
}

// instancePort reads a listener's port into field, which becomes null when the
// port is not known.
func (r *mqlClickhousedbInstance) instancePort(name string, field *plugin.TValue[int64]) (int64, error) {
	conn := clickhousedbConnection(r.MqlRuntime)
	db, err := conn.Client()
	if err != nil {
		return 0, err
	}
	port, known, err := serverPort(conn.Context(), db, name)
	if err != nil {
		return 0, err
	}
	if !known {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return port, nil
}

func (r *mqlClickhousedbInstance) tcpPort() (int64, error) {
	return r.instancePort("tcp_port", &r.TcpPort)
}

func (r *mqlClickhousedbInstance) tcpPortSecure() (int64, error) {
	return r.instancePort("tcp_port_secure", &r.TcpPortSecure)
}

func (r *mqlClickhousedbInstance) httpPort() (int64, error) {
	return r.instancePort("http_port", &r.HttpPort)
}

func (r *mqlClickhousedbInstance) httpsPort() (int64, error) {
	return r.instancePort("https_port", &r.HttpsPort)
}

// tlsEnabled reports whether either interface has a secure listener bound.
// Both are checked because a deployment may expose only one of them, and a
// server reachable in the clear on the interface its clients actually use is
// not made safe by the other one being encrypted.
//
// It reads the two port fields rather than querying for them again, so a policy
// that looks at tlsEnabled and at tcpPortSecure costs one round trip per port
// rather than one per read.
func (r *mqlClickhousedbInstance) tlsEnabled() (bool, error) {
	native := r.GetTcpPortSecure()
	if native.Error != nil {
		return false, native.Error
	}
	https := r.GetHttpsPort()
	if https.Error != nil {
		return false, https.Error
	}
	enabled := native.Data != 0 || https.Data != 0
	if !enabled && (native.IsNull() || https.IsNull()) {
		// One listener is off and the other is not known.
		r.TlsEnabled.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return enabled, nil
}

func (r *mqlClickhousedbInstance) roles() ([]any, error) {
	conn := clickhousedbConnection(r.MqlRuntime)
	db, err := conn.Client()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(conn.Context(),
		`SELECT name, storage FROM system.roles ORDER BY name`)
	if err != nil {
		return refusedList(err, "SELECT ON system.roles")
	}
	defer rows.Close()

	serverID := conn.ServerID()
	list := []any{}
	for rows.Next() {
		var name, storage string
		if err := rows.Scan(&name, &storage); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "clickhousedb.role", map[string]*llx.RawData{
			"__id":    llx.StringData(entityID(serverID, "role", storage, name)),
			"name":    llx.StringData(name),
			"storage": llx.StringData(storage),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlClickhousedbRole).cacheInstance = r
		list = append(list, res)
	}
	return list, rows.Err()
}

func (r *mqlClickhousedbInstance) settingsProfiles() ([]any, error) {
	conn := clickhousedbConnection(r.MqlRuntime)
	db, err := conn.Client()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(conn.Context(),
		`SELECT name, storage, num_elements, apply_to_all, apply_to_list
		 FROM system.settings_profiles ORDER BY name`)
	if err != nil {
		return refusedList(err, "SELECT ON system.settings_profiles")
	}
	defer rows.Close()

	serverID := conn.ServerID()
	list := []any{}
	for rows.Next() {
		var name, storage string
		var numElements uint64
		var applyToAll bool
		var applyToList []string
		if err := rows.Scan(&name, &storage, &numElements, &applyToAll, &applyToList); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "clickhousedb.settingsProfile", map[string]*llx.RawData{
			"__id":         llx.StringData(entityID(serverID, "settingsProfile", storage, name)),
			"name":         llx.StringData(name),
			"storage":      llx.StringData(storage),
			"numElements":  llx.IntData(int64(numElements)),
			"appliesToAll": llx.BoolData(applyToAll),
			"appliesTo":    llx.ArrayData(toAnySlice(applyToList), types.String),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

func (r *mqlClickhousedbInstance) quotas() ([]any, error) {
	conn := clickhousedbConnection(r.MqlRuntime)
	db, err := conn.Client()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(conn.Context(),
		`SELECT name, storage, keys, apply_to_all, apply_to_list
		 FROM system.quotas ORDER BY name`)
	if err != nil {
		return refusedList(err, "SELECT ON system.quotas")
	}
	defer rows.Close()

	serverID := conn.ServerID()
	list := []any{}
	for rows.Next() {
		var name, storage string
		var keys, applyToList []string
		var applyToAll bool
		if err := rows.Scan(&name, &storage, &keys, &applyToAll, &applyToList); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "clickhousedb.quota", map[string]*llx.RawData{
			"__id":         llx.StringData(entityID(serverID, "quota", storage, name)),
			"name":         llx.StringData(name),
			"storage":      llx.StringData(storage),
			"keys":         llx.ArrayData(toAnySlice(keys), types.String),
			"appliesToAll": llx.BoolData(applyToAll),
			"appliesTo":    llx.ArrayData(toAnySlice(applyToList), types.String),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

func (r *mqlClickhousedbInstance) clusters() ([]any, error) {
	conn := clickhousedbConnection(r.MqlRuntime)
	db, err := conn.Client()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(conn.Context(),
		`SELECT cluster, countDistinct(shard_num) AS shards, max(replica_num) AS replicas
		 FROM system.clusters GROUP BY cluster ORDER BY cluster`)
	if err != nil {
		return refusedList(err, "SELECT ON system.clusters")
	}
	defer rows.Close()

	serverID := conn.ServerID()
	list := []any{}
	for rows.Next() {
		var name string
		var shards, replicas uint64
		if err := rows.Scan(&name, &shards, &replicas); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "clickhousedb.cluster", map[string]*llx.RawData{
			"__id":            llx.StringData(serverID + "/cluster/" + name),
			"name":            llx.StringData(name),
			"shardCount":      llx.IntData(int64(shards)),
			"maxReplicaCount": llx.IntData(int64(replicas)),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

func (r *mqlClickhousedbInstance) serverSettings() ([]any, error) {
	conn := clickhousedbConnection(r.MqlRuntime)
	db, err := conn.Client()
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(conn.Context(),
		// `default` is a SQL reserved word; backtick-quote it so the query stays
		// valid across ClickHouse versions.
		"SELECT name, value, `default`, changed, description"+
			" FROM system.server_settings ORDER BY name")
	if err != nil {
		return refusedList(err, "SELECT ON system.server_settings")
	}
	defer rows.Close()

	serverID := conn.ServerID()
	list := []any{}
	for rows.Next() {
		var name, value, def, description string
		var changed bool
		if err := rows.Scan(&name, &value, &def, &changed, &description); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "clickhousedb.serverSetting", map[string]*llx.RawData{
			"__id":        llx.StringData(serverID + "/serverSetting/" + name),
			"name":        llx.StringData(name),
			"value":       llx.StringData(value),
			"default":     llx.StringData(def),
			"changed":     llx.BoolData(changed),
			"description": llx.StringData(description),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

// grantsFor renders the privileges granted to a user or role from system.grants
// into readable "<privilege> ON <scope>" strings. The grantee `name` is bound as
// a query parameter; `column` is concatenated into the SQL, so it must be a
// trusted literal column name ("user_name" or "role_name") and never user input.
func grantsFor(ctx context.Context, db *sql.DB, column, name string) ([]any, error) {
	rows, err := db.QueryContext(ctx,
		`SELECT * FROM system.grants WHERE `+column+` = ? ORDER BY access_type`, name)
	if err != nil {
		return refusedList(err, "SELECT ON system.grants")
	}
	defer rows.Close()

	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}

	out := []string{}
	for rows.Next() {
		values := make([]any, len(columns))
		ptrs := make([]any, len(columns))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		g, err := grantFromRow(columns, values)
		if err != nil {
			return nil, err
		}
		out = append(out, renderGrant(g.accessType, g.scope(), g.partialRevoke, g.grantOption))
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return toAnySlice(out), nil
}

// grantRow is one row of system.grants.
type grantRow struct {
	accessType string
	// object is what a privilege on a named object applies to: a user, a named
	// collection, a table engine, or a source such as S3.
	object string
	// database, table, and column are empty where the grant covers all of them.
	database, table, column string
	partialRevoke           bool
	grantOption             bool
	// wildcard marks a prefix grant ("app*.*"), whose last name is the prefix.
	wildcard bool
}

// grantFromRow decodes a system.grants row read with SELECT *. The columns are
// matched by name because access_object and is_wildcard were added over time,
// and a fixed column list would fail on a server without them.
func grantFromRow(columns []string, values []any) (grantRow, error) {
	var g grantRow
	if len(columns) != len(values) {
		return g, fmt.Errorf("system.grants: %d columns but %d values", len(columns), len(values))
	}
	text := map[string]*string{
		"access_type":   &g.accessType,
		"access_object": &g.object,
		"database":      &g.database,
		"table":         &g.table,
		"column":        &g.column,
	}
	flags := map[string]*bool{
		"is_partial_revoke": &g.partialRevoke,
		"grant_option":      &g.grantOption,
		"is_wildcard":       &g.wildcard,
	}
	for i, name := range columns {
		if dst, ok := text[name]; ok {
			s, err := nullableString(name, values[i])
			if err != nil {
				return g, fmt.Errorf("system.grants: %w", err)
			}
			if s != nil {
				*dst = *s
			}
		} else if dst, ok := flags[name]; ok {
			n, err := intValue(name, values[i])
			if err != nil {
				return g, fmt.Errorf("system.grants: %w", err)
			}
			*dst = n != 0
		}
	}
	return g, nil
}

// scope formats what the grant applies to, using "*" for the parts it does not
// narrow down.
func (g grantRow) scope() string {
	if g.object != "" {
		return g.object
	}
	db, tbl := g.database, g.table
	if g.wildcard {
		if tbl != "" {
			tbl += "*"
		} else {
			db += "*"
		}
	}
	if db == "" {
		db = "*"
	}
	if tbl == "" {
		tbl = "*"
	}
	scope := db + "." + tbl
	if g.column != "" {
		scope += "(" + g.column + ")"
	}
	return scope
}

// renderGrant renders a system.grants row the way SHOW GRANTS states it. A
// partial revoke with grant_option set revokes only the grant option, so the
// privilege itself stays in place: "REVOKE GRANT OPTION FOR <privilege> ON
// <scope>", not "REVOKE <privilege> ... WITH GRANT OPTION".
func renderGrant(accessType, scope string, partialRevoke, grantOption bool) string {
	switch {
	case partialRevoke && grantOption:
		return "REVOKE GRANT OPTION FOR " + accessType + " ON " + scope
	case partialRevoke:
		return "REVOKE " + accessType + " ON " + scope
	case grantOption:
		return accessType + " ON " + scope + " WITH GRANT OPTION"
	default:
		return accessType + " ON " + scope
	}
}
