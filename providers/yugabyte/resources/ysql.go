// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/yugabyte/connection"
	"go.mondoo.com/mql/types"
)

func (r *mqlYugabyteYsql) id() (string, error) {
	return "yugabyte.ysql", nil
}

func (r *mqlYugabyteYsql) version() (string, error) {
	rows, err := ysqlQuery(r.MqlRuntime, `SELECT version()`)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var v string
	for rows.Next() {
		if err := rows.Scan(&v); err != nil {
			return "", err
		}
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	if v == "" {
		return "", errors.New("YSQL returned no version")
	}
	return v, nil
}

func (r *mqlYugabyteYsql) authenticationEnabled() (bool, error) {
	enabled, err := tserverFlagEverywhere(r.MqlRuntime, "ysql_enable_auth")
	if err != nil || enabled {
		return enabled, err
	}
	custom, err := customHBARulesAnywhere(r.MqlRuntime)
	if err != nil {
		return false, err
	}
	if custom {
		// Without the flag, connections the rules do not match are trusted or
		// refused depending on TLS, and those they match authenticate as the
		// rules say. The flag alone does not answer.
		r.AuthenticationEnabled.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return false, nil
}

func (r *mqlYugabyteYsql) customHbaRulesConfigured() (bool, error) {
	return customHBARulesAnywhere(r.MqlRuntime)
}

// hbaFlags are the tablet server flags that hold host-based authentication
// rules. ysql_hba_conf is the deprecated spelling.
var hbaFlags = []string{"ysql_hba_conf_csv", "ysql_hba_conf"}

// customHBARulesAnywhere reports whether any tablet server sets its own
// host-based authentication rules. The rules can hold an LDAP bind password,
// so the server masks the flag's value; whether it is set shows in its type.
func customHBARulesAnywhere(runtime *plugin.Runtime) (bool, error) {
	servers, err := tserverFlagSets(runtime)
	if err != nil {
		return false, err
	}
	return anyHasCustomHBARules(servers)
}

func anyHasCustomHBARules(servers [][]connection.Flag) (bool, error) {
	if len(servers) == 0 {
		return false, errors.New("the cluster reports no tablet servers to read ysql_hba_conf_csv from")
	}
	for _, flags := range servers {
		reported := false
		for _, f := range flags {
			if !slices.Contains(hbaFlags, f.Name) {
				continue
			}
			reported = true
			if f.Type == "Custom" {
				return true, nil
			}
		}
		if !reported {
			return false, errors.New("a tablet server does not report the ysql_hba_conf_csv flag")
		}
	}
	return false, nil
}

func (r *mqlYugabyteYsql) tlsEnabled() (bool, error) {
	return tserverFlagEverywhere(r.MqlRuntime, "use_client_to_server_encryption")
}

func (r *mqlYugabyteYsql) settings() ([]any, error) {
	rows, err := ysqlQuery(r.MqlRuntime, `SELECT name, COALESCE(setting, ''), COALESCE(source, ''), COALESCE(context, ''), COALESCE(pending_restart, false)
		FROM pg_catalog.pg_settings ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []any{}
	for rows.Next() {
		var name, value, source, context string
		var pending bool
		if err := rows.Scan(&name, &value, &source, &context, &pending); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "yugabyte.ysql.setting", map[string]*llx.RawData{
			"__id":           llx.StringData("yugabyte.ysql.setting/" + name),
			"name":           llx.StringData(name),
			"value":          llx.StringData(value),
			"source":         llx.StringData(source),
			"context":        llx.StringData(context),
			"pendingRestart": llx.BoolData(pending),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

// hbaRow is one row of pg_hba_file_rules.
type hbaRow struct {
	lineNumber int64
	ruleType   string
	databases  []string
	users      []string
	address    string
	netmask    string
	method     string
	options    []string
	err        string
}

func (r *mqlYugabyteYsql) hbaRules() ([]any, error) {
	rows, err := ysqlQuery(r.MqlRuntime, `SELECT COALESCE(line_number, 0), COALESCE(type, ''),
		COALESCE(database, ARRAY[]::text[]), COALESCE(user_name, ARRAY[]::text[]),
		COALESCE(address, ''), COALESCE(netmask, ''), COALESCE(auth_method, ''),
		COALESCE(options, ARRAY[]::text[]), COALESCE(error, '')
		FROM pg_catalog.pg_hba_file_rules ORDER BY line_number`)
	if err != nil {
		return nil, refused(err, "superuser (SELECT ON pg_hba_file_rules)")
	}
	defer rows.Close()
	list := []any{}
	for rows.Next() {
		var row hbaRow
		if err := rows.Scan(&row.lineNumber, &row.ruleType, &row.databases, &row.users,
			&row.address, &row.netmask, &row.method, &row.options, &row.err); err != nil {
			// pg_hba_file_rules is a superuser-only set-returning function, so
			// a permission denial surfaces while rows are produced, not at Query.
			return nil, refused(err, "superuser (SELECT ON pg_hba_file_rules)")
		}
		res, err := CreateResource(r.MqlRuntime, "yugabyte.ysql.hbaRule", hbaArgs(row, len(list)))
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, refused(rows.Err(), "superuser (SELECT ON pg_hba_file_rules)")
}

// hbaArgs builds the resource args for one host-based authentication rule.
// ordinal is the rule's position in the result, used for the __id when
// line_number is NULL (COALESCE maps it to 0 for file/global parse-error rows) so
// that several such error rows do not collide on a shared ".../0" key.
func hbaArgs(row hbaRow, ordinal int) map[string]*llx.RawData {
	key := strconv.FormatInt(row.lineNumber, 10)
	if row.lineNumber == 0 {
		key = "error-" + strconv.Itoa(ordinal)
	}
	return map[string]*llx.RawData{
		"__id":       llx.StringData("yugabyte.ysql.hbaRule/" + key),
		"lineNumber": llx.IntData(row.lineNumber),
		"type":       llx.StringData(row.ruleType),
		"databases":  llx.ArrayData(toAnySlice(row.databases), types.String),
		"users":      llx.ArrayData(toAnySlice(row.users), types.String),
		"address":    llx.StringData(row.address),
		"netmask":    llx.StringData(row.netmask),
		"method":     llx.StringData(row.method),
		"options":    llx.MapData(parseHBAOptions(row.options), types.String),
		"error":      llx.StringData(redactHBAError(row.err)),
	}
}

// redacted stands in for a value that is or may be a credential, as the
// server itself masks sensitive flags.
const redacted = "***"

// publicHBAOptions are the method options whose value is not a credential.
// ldapbindpasswd is the known one that is; an option missing here, such as one
// a later version adds, is redacted too.
var publicHBAOptions = map[string]struct{}{
	"clientcert":             {},
	"clientname":             {},
	"compat_realm":           {},
	"delegate_ident_mapping": {},
	"include_realm":          {},
	"issuer":                 {},
	"jwt_audiences":          {},
	"jwt_issuers":            {},
	"jwt_jwks_path":          {},
	"jwt_matching_claim_key": {},
	"krb_realm":              {},
	"ldapbasedn":             {},
	"ldapbinddn":             {},
	"ldapport":               {},
	"ldapprefix":             {},
	"ldapscheme":             {},
	"ldapscope":              {},
	"ldapsearchattribute":    {},
	"ldapsearchfilter":       {},
	"ldapserver":             {},
	"ldapsuffix":             {},
	"ldaptls":                {},
	"map":                    {},
	"pam_use_hostname":       {},
	"pamservice":             {},
	"scope":                  {},
	"upn_username":           {},
	"validator":              {},
}

// parseHBAOptions turns the name=value entries of pg_hba_file_rules.options
// into a map. An entry without "=" maps to an empty value. The value of an
// option not in publicHBAOptions is redacted.
func parseHBAOptions(options []string) map[string]any {
	out := make(map[string]any, len(options))
	for _, opt := range options {
		k, v, _ := strings.Cut(opt, "=")
		// A badly quoted rule can put the password option inside the value of
		// a public one.
		if _, ok := publicHBAOptions[k]; v != "" && (!ok || strings.Contains(strings.ToLower(v), "passw")) {
			v = redacted
		}
		out[k] = v
	}
	return out
}

// hbaErrorTail matches the messages that end in unquoted text of the rule.
var hbaErrorTail = regexp.MustCompile(`(?s)^(authentication option not in name=value format|unsupported LDAP URL scheme): .*$`)

// redactHBAError drops the text a parse error quotes from the rule. The parser
// quotes whatever it could not read, which in a rule with a misplaced quote
// can be a part of the LDAP bind password.
func redactHBAError(msg string) string {
	if m := hbaErrorTail.FindStringSubmatch(msg); m != nil {
		return m[1] + ": " + redacted
	}
	first, last := strings.Index(msg, `"`), strings.LastIndex(msg, `"`)
	if first < 0 {
		return msg
	}
	if first == last {
		return msg[:first] + redacted
	}
	return msg[:first] + `"` + redacted + `"` + msg[last+1:]
}

// ysqlDatabaseRow is one database from pg_database.
type ysqlDatabaseRow struct {
	name       string
	owner      string
	allowConn  bool
	isTemplate bool
	connLimit  int64
}

// ysqlDatabaseRows lists every database once per connection.
func ysqlDatabaseRows(runtime *plugin.Runtime) ([]ysqlDatabaseRow, error) {
	v, err := ybConnection(runtime).Memo("ysqlDatabases", func() (any, error) {
		rows, err := ysqlQuery(runtime, `SELECT d.datname, pg_catalog.pg_get_userbyid(d.datdba), d.datallowconn, d.datistemplate, d.datconnlimit
			FROM pg_catalog.pg_database d ORDER BY d.datname`)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		list := []ysqlDatabaseRow{}
		for rows.Next() {
			var row ysqlDatabaseRow
			if err := rows.Scan(&row.name, &row.owner, &row.allowConn, &row.isTemplate, &row.connLimit); err != nil {
				return nil, err
			}
			list = append(list, row)
		}
		return list, rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return v.([]ysqlDatabaseRow), nil
}

func ysqlDatabaseArgs(row ysqlDatabaseRow) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":             llx.StringData("yugabyte.ysql.database/" + row.name),
		"name":             llx.StringData(row.name),
		"allowConnections": llx.BoolData(row.allowConn),
		"isTemplate":       llx.BoolData(row.isTemplate),
		"connectionLimit":  llx.IntData(row.connLimit),
	}
}

// initYugabyteYsqlDatabase resolves a database by name, for typed references
// such as the database of a connection.
func initYugabyteYsqlDatabase(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	raw, ok := args["name"]
	if !ok {
		return nil, nil, errors.New("yugabyte.ysql.database needs a name")
	}
	name, _ := raw.Value.(string)
	rows, err := ysqlDatabaseRows(runtime)
	if err != nil {
		return nil, nil, err
	}
	for _, row := range rows {
		if row.name == name {
			res, err := CreateResource(runtime, "yugabyte.ysql.database", ysqlDatabaseArgs(row))
			if err != nil {
				return nil, nil, err
			}
			res.(*mqlYugabyteYsqlDatabase).ownerName = row.owner
			return nil, res, nil
		}
	}
	return nil, nil, fmt.Errorf("yugabyte.ysql.database %q not found", name)
}

// resolveDatabase resolves a database by name. A name that is no database
// resolves to null.
func resolveDatabase(runtime *plugin.Runtime, name string, field *plugin.TValue[*mqlYugabyteYsqlDatabase]) (*mqlYugabyteYsqlDatabase, error) {
	rows, err := ysqlDatabaseRows(runtime)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.name == name {
			res, err := NewResource(runtime, "yugabyte.ysql.database", map[string]*llx.RawData{
				"name": llx.StringData(name),
			})
			if err != nil {
				return nil, err
			}
			return res.(*mqlYugabyteYsqlDatabase), nil
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlYugabyteYsql) databases() ([]any, error) {
	rows, err := ysqlDatabaseRows(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := make([]any, 0, len(rows))
	for _, row := range rows {
		res, err := CreateResource(r.MqlRuntime, "yugabyte.ysql.database", ysqlDatabaseArgs(row))
		if err != nil {
			return nil, err
		}
		res.(*mqlYugabyteYsqlDatabase).ownerName = row.owner
		list = append(list, res)
	}
	return list, nil
}

type mqlYugabyteYsqlDatabaseInternal struct {
	ownerName string
}

func (r *mqlYugabyteYsqlDatabase) owner() (*mqlYugabyteYsqlRole, error) {
	return resolveRole(r.MqlRuntime, r.ownerName, &r.Owner)
}

func (r *mqlYugabyteYsql) extensions() ([]any, error) {
	rows, err := ysqlQuery(r.MqlRuntime, `SELECT e.extname, e.extversion, n.nspname
		FROM pg_catalog.pg_extension e JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
		ORDER BY e.extname`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []any{}
	for rows.Next() {
		var name, version, schema string
		if err := rows.Scan(&name, &version, &schema); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "yugabyte.ysql.extension", map[string]*llx.RawData{
			"__id":    llx.StringData("yugabyte.ysql.extension/" + name),
			"name":    llx.StringData(name),
			"version": llx.StringData(version),
			"schema":  llx.StringData(schema),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}
