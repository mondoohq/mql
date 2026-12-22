// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/url"
	"regexp"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// --- tablespaces ------------------------------------------------------------

func (r *mqlPostgresdbInstance) tablespaces() ([]any, error) {
	pool, err := pgPool(r.MqlRuntime, "")
	if err != nil {
		return nil, err
	}
	rows, err := pool.Query(pgContext(),
		`SELECT t.spcname, t.oid::bigint, COALESCE(o.rolname, ''), COALESCE(pg_tablespace_location(t.oid), '')
		 FROM pg_tablespace t LEFT JOIN pg_roles o ON t.spcowner = o.oid ORDER BY t.spcname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []any{}
	for rows.Next() {
		var name, ownerName, location string
		var oid int64
		if err := rows.Scan(&name, &oid, &ownerName, &location); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "postgresdb.tablespace", map[string]*llx.RawData{
			"__id":     llx.StringData(r.SystemIdentifier.Data + "/tablespace/" + name),
			"name":     llx.StringData(name),
			"oid":      llx.IntData(oid),
			"location": llx.StringData(location),
		})
		if err != nil {
			return nil, err
		}
		ts := res.(*mqlPostgresdbTablespace)
		ts.cacheOwner = ownerName
		list = append(list, ts)
	}
	return list, rows.Err()
}

func (r *mqlPostgresdbTablespace) owner() (*mqlPostgresdbRole, error) {
	return resolveRoleRef(r.MqlRuntime, r.cacheOwner, &r.Owner)
}

func (r *mqlPostgresdbTablespace) privileges() ([]any, error) {
	pool, err := pgPool(r.MqlRuntime, "")
	if err != nil {
		return nil, err
	}
	return aclPrivileges(r.MqlRuntime, pool, r.__id,
		`SELECT COALESCE(gr.rolname, 'PUBLIC'), a.privilege_type, a.is_grantable
		 FROM pg_tablespace t, aclexplode(COALESCE(t.spcacl, acldefault('t', t.spcowner))) a
		 LEFT JOIN pg_roles gr ON gr.oid = a.grantee
		 WHERE t.spcname = $1`, r.Name.Data)
}

// --- foreign servers --------------------------------------------------------

// redactOptions drops any option whose key carries a secret. Options are
// "key=value" pairs; benign keys such as "password_required" are kept.
func redactOptions(in []string) []any {
	out := []any{}
	for _, opt := range in {
		key, _, _ := strings.Cut(opt, "=")
		if isSecretKey(strings.TrimSpace(key)) {
			continue
		}
		out = append(out, opt)
	}
	return out
}

func (r *mqlPostgresdbDatabase) foreignServers() ([]any, error) {
	if !r.AllowConnections.Data {
		return []any{}, nil
	}
	pool, err := pgPool(r.MqlRuntime, r.Name.Data)
	if err != nil {
		return nil, err
	}
	rows, err := pool.Query(pgContext(),
		`SELECT s.srvname, COALESCE(s.srvtype, ''), COALESCE(s.srvversion, ''),
			w.fdwname, COALESCE(o.rolname, ''), COALESCE(s.srvoptions, '{}')
		 FROM pg_foreign_server s
		 JOIN pg_foreign_data_wrapper w ON s.srvfdw = w.oid
		 LEFT JOIN pg_roles o ON s.srvowner = o.oid ORDER BY s.srvname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []any{}
	for rows.Next() {
		var name, srvType, version, fdwName, ownerName string
		var options []string
		if err := rows.Scan(&name, &srvType, &version, &fdwName, &ownerName, &options); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "postgresdb.foreignServer", map[string]*llx.RawData{
			"__id":    llx.StringData(r.__id + "/foreignserver/" + name),
			"name":    llx.StringData(name),
			"type":    llx.StringData(srvType),
			"version": llx.StringData(version),
			"fdwName": llx.StringData(fdwName),
			"options": llx.ArrayData(redactOptions(options), types.String),
		})
		if err != nil {
			return nil, err
		}
		fs := res.(*mqlPostgresdbForeignServer)
		fs.cacheOwner = ownerName
		fs.cacheDatabase = r.Name.Data
		list = append(list, fs)
	}
	return list, rows.Err()
}

func (r *mqlPostgresdbForeignServer) owner() (*mqlPostgresdbRole, error) {
	return resolveRoleRef(r.MqlRuntime, r.cacheOwner, &r.Owner)
}

func (r *mqlPostgresdbForeignServer) userMappings() ([]any, error) {
	pool, err := pgPool(r.MqlRuntime, r.cacheDatabase)
	if err != nil {
		return nil, err
	}
	rows, err := pool.Query(pgContext(),
		`SELECT COALESCE(um.usename, 'PUBLIC'), um.srvname, COALESCE(um.umoptions, '{}')
		 FROM pg_user_mappings um WHERE um.srvname = $1`, r.Name.Data)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []any{}
	for rows.Next() {
		var role, server string
		var options []string
		if err := rows.Scan(&role, &server, &options); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "postgresdb.userMapping", map[string]*llx.RawData{
			"__id":    llx.StringData(r.__id + "/mapping/" + role),
			"role":    llx.StringData(role),
			"server":  llx.StringData(server),
			"options": llx.ArrayData(redactOptions(options), types.String),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

// --- replication ------------------------------------------------------------

func (r *mqlPostgresdbInstance) replicationSlots() ([]any, error) {
	// Replication slots arrived in 9.4; an older server has none.
	if !pgAtLeast(r.MqlRuntime, pgVersion94) {
		return []any{}, nil
	}
	pool, err := pgPool(r.MqlRuntime, "")
	if err != nil {
		return nil, err
	}
	rows, err := pool.Query(pgContext(),
		`SELECT slot_name, slot_type, active, COALESCE(database, ''), `+pgColumn(r.MqlRuntime, pgVersion10, "temporary", "false")+`
		 FROM pg_replication_slots ORDER BY slot_name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []any{}
	for rows.Next() {
		var name, slotType, database string
		var active, temporary bool
		if err := rows.Scan(&name, &slotType, &active, &database, &temporary); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "postgresdb.replicationSlot", map[string]*llx.RawData{
			"__id":      llx.StringData(r.SystemIdentifier.Data + "/slot/" + name),
			"name":      llx.StringData(name),
			"slotType":  llx.StringData(slotType),
			"active":    llx.BoolData(active),
			"database":  llx.StringData(database),
			"temporary": llx.BoolData(temporary),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

func (r *mqlPostgresdbDatabase) publications() ([]any, error) {
	if !r.AllowConnections.Data {
		return []any{}, nil
	}
	// Logical replication arrived in 10; an older server has no publications.
	if !pgAtLeast(r.MqlRuntime, pgVersion10) {
		return []any{}, nil
	}
	pool, err := pgPool(r.MqlRuntime, r.Name.Data)
	if err != nil {
		return nil, err
	}
	rows, err := pool.Query(pgContext(),
		`SELECT p.pubname, COALESCE(o.rolname, ''), p.puballtables,
			p.pubinsert, p.pubupdate, p.pubdelete, `+pgColumn(r.MqlRuntime, pgVersion11, "p.pubtruncate", "false")+`
		 FROM pg_publication p LEFT JOIN pg_roles o ON p.pubowner = o.oid ORDER BY p.pubname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []any{}
	for rows.Next() {
		var name, ownerName string
		var allTables, insert, update, del, truncate bool
		if err := rows.Scan(&name, &ownerName, &allTables, &insert, &update, &del, &truncate); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "postgresdb.publication", map[string]*llx.RawData{
			"__id":      llx.StringData(r.__id + "/publication/" + name),
			"name":      llx.StringData(name),
			"allTables": llx.BoolData(allTables),
			"insert":    llx.BoolData(insert),
			"update":    llx.BoolData(update),
			"delete":    llx.BoolData(del),
			"truncate":  llx.BoolData(truncate),
		})
		if err != nil {
			return nil, err
		}
		pub := res.(*mqlPostgresdbPublication)
		pub.cacheOwner = ownerName
		list = append(list, pub)
	}
	return list, rows.Err()
}

// redactedValue replaces every secret in a sanitized connection string.
const redactedValue = "REDACTED"

// secretKeySuffixes are the endings of option names that hold a secret: libpq
// keywords (password, sslpassword, oauth_client_secret, scram_client_key,
// scram_server_key), pg_hba.conf options (ldapbindpasswd, radiussecrets), and
// the options of foreign-data wrappers other than postgres_fdw (api_key,
// secret_access_key, session_token).
var secretKeySuffixes = []string{
	"password", "passwd", "pwd", "passphrase", "secret", "secrets", "token", "credentials",
	"client_key", "server_key", "secret_key", "access_key", "private_key", "api_key", "apikey", "sa_key",
	"connection_string", "conn_string",
}

// isSecretKey reports whether the value of a connection keyword or option is a
// secret. Matching the ending keeps names that only talk about one, such as
// password_required or oauth_client_id. libpq keywords are case-sensitive, but
// any case is matched so a near-miss spelling can never leak.
func isSecretKey(key string) bool {
	key = strings.ToLower(key)
	for _, suffix := range secretKeySuffixes {
		if strings.HasSuffix(key, suffix) {
			return true
		}
	}
	return false
}

// redactValues replaces the secret values of "key=value" settings: pg_hba.conf
// options (ldapbindpasswd, radiussecrets) and role parameters
// (pgrst.jwt_secret). The names stay, since a secret stored there is worth
// reporting.
func redactValues(in []string) []any {
	out := make([]any, len(in))
	for i, opt := range in {
		key, _, _ := strings.Cut(opt, "=")
		if isSecretKey(strings.TrimSpace(key)) {
			opt = key + "=" + redactedValue
		}
		out[i] = opt
	}
	return out
}

// sanitizeConnInfo removes every secret from a subscription connection
// string. It covers both libpq formats, following libpq's own parser
// (conninfo_parse and conninfo_uri_parse_options in fe-connect.c):
//
//   - keyword/value: whitespace is allowed around '=', values may be
//     single-quoted, and a backslash escapes the next character both inside
//     and outside quotes
//   - URI: the password in the userinfo, and secret query parameters (whose
//     keys may be percent-encoded)
//
// A string that does not parse is cut off at the point parsing failed, so a
// malformed value can never pass through unredacted.
func sanitizeConnInfo(conninfo string) string {
	s := strings.TrimSpace(conninfo)
	if strings.HasPrefix(s, "postgresql://") || strings.HasPrefix(s, "postgres://") {
		return sanitizeConnURI(s)
	}
	return sanitizeConnKeywords(s)
}

func isConnSpace(c byte) bool {
	// libpq uses isspace(): space, \t, \n, \v, \f, \r
	return c == ' ' || c == '\t' || c == '\n' || c == '\v' || c == '\f' || c == '\r'
}

// sanitizeConnKeywords redacts secrets in a keyword/value connection string.
// Non-secret pairs and the whitespace between pairs are kept verbatim; a
// secret pair is rewritten as "<keyword>=REDACTED".
func sanitizeConnKeywords(s string) string {
	var out strings.Builder
	i := 0
	for i < len(s) {
		// whitespace between pairs is copied as is
		start := i
		for i < len(s) && isConnSpace(s[i]) {
			i++
		}
		out.WriteString(s[start:i])
		if i >= len(s) {
			break
		}
		pairStart := i

		// keyword: up to '=' or whitespace
		for i < len(s) && s[i] != '=' && !isConnSpace(s[i]) {
			i++
		}
		key := s[pairStart:i]
		for i < len(s) && isConnSpace(s[i]) {
			i++
		}
		if i >= len(s) || s[i] != '=' || key == "" {
			// libpq rejects this ("missing = after keyword"); stop here
			out.WriteString(redactedValue)
			return out.String()
		}
		i++ // '='
		for i < len(s) && isConnSpace(s[i]) {
			i++
		}

		// value: single-quoted or up to whitespace, with backslash escapes
		terminated := true
		if i < len(s) && s[i] == '\'' {
			i++
			terminated = false
			for i < len(s) {
				if s[i] == '\\' {
					i += 2
					continue
				}
				if s[i] == '\'' {
					i++
					terminated = true
					break
				}
				i++
			}
		} else {
			for i < len(s) && !isConnSpace(s[i]) {
				if s[i] == '\\' {
					i++
				}
				i++
			}
		}
		if i > len(s) {
			i = len(s)
		}
		if !terminated {
			// unterminated quoted string: libpq rejects it
			out.WriteString(redactedValue)
			return out.String()
		}

		if isSecretKey(key) {
			out.WriteString(key + "=" + redactedValue)
		} else {
			out.WriteString(s[pairStart:i])
		}
	}
	return out.String()
}

// connURIHosts matches the host list of a connection URI: comma-separated
// hosts, each with an optional port, and IPv6 addresses in brackets.
var connURIHosts = regexp.MustCompile(`^` + connURIHost + `(?:,` + connURIHost + `)*$`)

const connURIHost = `(?:\[[0-9A-Za-z:.%]+\]|[^\[\]@:]*)(?::[0-9]*)?`

// isWellFormedConnURI reports whether the part of a connection URI after the
// userinfo reads as hosts, a database name and a query. If it does not, the
// userinfo probably had a password that was not encoded, and part of that
// password is in the text that follows.
func isWellFormedConnURI(rest string) bool {
	rest, query, _ := strings.Cut(rest, "?")
	hosts, database, _ := strings.Cut(rest, "/")
	if !connURIHosts.MatchString(hosts) || strings.Contains(database, "@") {
		return false
	}
	if query == "" {
		return true
	}
	for _, param := range strings.Split(query, "&") {
		key, value, hasValue := strings.Cut(param, "=")
		if !hasValue || strings.Contains(key, "@") {
			return false
		}
		// A user name can have an '@' (user@server), and a secret is redacted
		// whatever it contains.
		if strings.Contains(value, "@") && key != "user" && !isSecretKey(key) {
			return false
		}
	}
	return true
}

// sanitizeConnURI redacts the userinfo password and secret query parameters
// of a postgresql:// or postgres:// connection URI. Everything after the first
// ':' or '?' is redacted if the URI is not well formed.
func sanitizeConnURI(s string) string {
	schemeEnd := strings.Index(s, "://") + len("://")
	rest := s[schemeEnd:]
	// libpq ends the userinfo at the first '@' unless a '/' comes first, so a
	// password can contain a raw '?'.
	userinfo, after := "", rest
	if end := strings.IndexAny(rest, "@/"); end >= 0 && rest[end] == '@' {
		// further '@' before the path belong to a password that was not encoded
		host := len(rest)
		if i := strings.IndexAny(rest[end:], "/?"); i >= 0 {
			host = end + i
		}
		end = strings.LastIndexByte(rest[:host], '@')
		userinfo, after = rest[:end+1], rest[end+1:]
	}
	if !isWellFormedConnURI(after) {
		// The password starts after the first ':', or in the query.
		if i := strings.IndexAny(rest, ":?"); i >= 0 {
			return s[:schemeEnd] + rest[:i+1] + redactedValue
		}
	}
	if user, _, found := strings.Cut(userinfo, ":"); found {
		userinfo = user + ":" + redactedValue + "@"
	}
	rest = userinfo + after
	query, hasQuery := "", false
	rest, query, hasQuery = strings.Cut(rest, "?")

	out := s[:schemeEnd] + rest
	if !hasQuery {
		return out
	}
	params := strings.Split(query, "&")
	for i, param := range params {
		rawKey, _, hasValue := strings.Cut(param, "=")
		key, err := url.QueryUnescape(rawKey)
		if err != nil {
			key = rawKey
		}
		switch {
		case isSecretKey(key) || (err != nil && hasValue):
			params[i] = rawKey + "=" + redactedValue
		case !hasValue && param != "":
			// libpq rejects this; it can be part of a password that was
			// not encoded
			params[i] = redactedValue
		}
	}
	return out + "?" + strings.Join(params, "&")
}

// subscriptionResourceID keys a subscription by its database too: names are
// unique within a database, while pg_subscription lists the whole cluster.
func subscriptionResourceID(systemID string, databaseOid int64, name string) string {
	return systemID + "/subscription/" + intToStr(databaseOid) + "/" + name
}

func (r *mqlPostgresdbInstance) subscriptions() ([]any, error) {
	// Logical replication arrived in 10; an older server has no subscriptions.
	if !pgAtLeast(r.MqlRuntime, pgVersion10) {
		return []any{}, nil
	}
	pool, err := pgPool(r.MqlRuntime, "")
	if err != nil {
		return nil, err
	}
	// pg_subscription.subconninfo is readable by superusers only.
	rows, err := pool.Query(pgContext(),
		`SELECT s.subdbid::bigint, s.subname, COALESCE(o.rolname, ''), s.subenabled, COALESCE(s.subconninfo, '')
		 FROM pg_subscription s LEFT JOIN pg_roles o ON s.subowner = o.oid ORDER BY s.subname, s.subdbid`)
	if err != nil {
		return refusedList(err, pgSubscriptionsPermission)
	}
	defer rows.Close()

	list := []any{}
	for rows.Next() {
		var name, ownerName, conninfo string
		var databaseOid int64
		var enabled bool
		if err := rows.Scan(&databaseOid, &name, &ownerName, &enabled, &conninfo); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "postgresdb.subscription", map[string]*llx.RawData{
			"__id":                llx.StringData(subscriptionResourceID(r.SystemIdentifier.Data, databaseOid, name)),
			"name":                llx.StringData(name),
			"enabled":             llx.BoolData(enabled),
			"connectionSanitized": llx.StringData(sanitizeConnInfo(conninfo)),
		})
		if err != nil {
			return nil, err
		}
		sub := res.(*mqlPostgresdbSubscription)
		sub.cacheOwner = ownerName
		list = append(list, sub)
	}
	if err := rows.Err(); err != nil {
		return refusedList(err, pgSubscriptionsPermission)
	}
	return list, nil
}

// pgSubscriptionsPermission is the privilege a role needs to read the
// subscriptions query.
const pgSubscriptionsPermission = "SELECT ON pg_catalog.pg_subscription"

func (r *mqlPostgresdbPublication) owner() (*mqlPostgresdbRole, error) {
	return resolveRoleRef(r.MqlRuntime, r.cacheOwner, &r.Owner)
}

func (r *mqlPostgresdbSubscription) owner() (*mqlPostgresdbRole, error) {
	return resolveRoleRef(r.MqlRuntime, r.cacheOwner, &r.Owner)
}
