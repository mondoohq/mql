// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/supabase/connection"
	"go.mondoo.com/mql/types"
)

// The queries below run through the read-only query endpoint as the
// project's read-only database user. They read the Postgres catalog only
// (pg_class, pg_namespace, pg_attribute, pg_type, pg_policy, pg_roles) and the
// privilege inquiry function has_table_privilege; no query reads a row of a
// user table. The endpoint requires every reference to be schema qualified.
//
// Array columns are returned as json so their shape does not depend on how the
// endpoint renders a Postgres array type.

// tablePrivileges are the table privileges reported for the anon and
// authenticated roles.
var tablePrivileges = []string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}

// rolePrivilegesExpr returns a json array of the privileges the role holds on
// the relation c. A project without the role yields an empty array instead of
// an error from has_table_privilege.
//
// role is interpolated into the SQL as a literal, so it must be a safe SQL
// identifier literal and never user input. It is only ever called with the
// fixed role names in tablesQuery ("anon", "authenticated").
func rolePrivilegesExpr(role string) string {
	quoted := make([]string, len(tablePrivileges))
	for i, p := range tablePrivileges {
		quoted[i] = "'" + p + "'"
	}
	return `CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles r WHERE r.rolname = '` + role + `')
	THEN COALESCE((SELECT pg_catalog.json_agg(p.priv ORDER BY p.priv)
		FROM pg_catalog.unnest(ARRAY[` + strings.Join(quoted, ", ") + `]) AS p(priv)
		WHERE pg_catalog.has_table_privilege('` + role + `', c.oid, p.priv)), '[]'::json)
	ELSE '[]'::json END`
}

// tablesQuery lists ordinary and partitioned tables outside the system
// schemas with their row-level security flags, role privileges, and pgvector
// columns.
var tablesQuery = `SELECT n.nspname::text AS schema,
	c.relname::text AS name,
	c.oid::bigint::text AS oid,
	c.relkind::text AS relkind,
	c.relrowsecurity AS rls_enabled,
	c.relforcerowsecurity AS rls_forced,
	` + rolePrivilegesExpr("anon") + ` AS anon_privileges,
	` + rolePrivilegesExpr("authenticated") + ` AS authenticated_privileges,
	COALESCE((SELECT pg_catalog.json_agg(a.attname::text ORDER BY a.attnum)
		FROM pg_catalog.pg_attribute a
		JOIN pg_catalog.pg_type t ON t.oid = a.atttypid
		WHERE a.attrelid = c.oid AND a.attnum > 0 AND NOT a.attisdropped
		AND t.typname IN ('vector', 'halfvec', 'sparsevec')), '[]'::json) AS vector_columns
FROM pg_catalog.pg_class c
JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p')
	AND n.nspname NOT IN ('pg_catalog', 'information_schema')
	AND n.nspname NOT LIKE 'pg\_toast%'
	AND n.nspname NOT LIKE 'pg\_temp\_%'
ORDER BY n.nspname, c.relname`

// policiesQuery lists every row-level security policy with the relation it
// is attached to. A role oid of 0 stands for PUBLIC.
const policiesQuery = `SELECT pol.polrelid::bigint::text AS table_oid,
	pol.polname::text AS name,
	pol.polcmd::text AS command,
	pol.polpermissive AS permissive,
	COALESCE((SELECT pg_catalog.json_agg(CASE WHEN x = 0 THEN 'PUBLIC'
		ELSE (SELECT r.rolname::text FROM pg_catalog.pg_roles r WHERE r.oid = x) END)
		FROM pg_catalog.unnest(pol.polroles) AS x), '[]'::json) AS roles,
	COALESCE(pg_catalog.pg_get_expr(pol.polqual, pol.polrelid), '') AS using_expression,
	COALESCE(pg_catalog.pg_get_expr(pol.polwithcheck, pol.polrelid), '') AS check_expression
FROM pg_catalog.pg_policy pol
ORDER BY pol.polrelid, pol.polname`

// textArray decodes an array column. It accepts a JSON array, which is what
// the json_agg columns produce, and falls back to a Postgres array literal
// such as {a,b} in case the endpoint renders the column as text.
type textArray []string

func (t *textArray) UnmarshalJSON(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "null" {
		*t = textArray{}
		return nil
	}
	var list []string
	if err := json.Unmarshal(b, &list); err == nil {
		*t = list
		return nil
	}
	var literal string
	if err := json.Unmarshal(b, &literal); err != nil {
		return fmt.Errorf("array column: %w", err)
	}
	// A json column rendered as a string holds the JSON array itself.
	if err := json.Unmarshal([]byte(literal), &list); err == nil {
		*t = list
		return nil
	}
	*t = parsePgArrayLiteral(literal)
	return nil
}

// parsePgArrayLiteral reads a one-dimensional Postgres array literal of
// identifiers, such as {anon,authenticated} or {"my role",PUBLIC}.
func parsePgArrayLiteral(s string) []string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "{")
	s = strings.TrimSuffix(s, "}")
	out := []string{}
	if s == "" {
		return out
	}
	var cur strings.Builder
	inQuotes, escaped := false, false
	for _, r := range s {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\':
			escaped = true
		case r == '"':
			inQuotes = !inQuotes
		case r == ',' && !inQuotes:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(r)
		}
	}
	out = append(out, cur.String())
	return out
}

// flexInt decodes an integer column that may arrive as a JSON number or as a
// string, which is how the queries above return object identifiers.
type flexInt int64

func (f *flexInt) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return fmt.Errorf("integer column: %w", err)
	}
	*f = flexInt(v)
	return nil
}

type tableRow struct {
	Schema                  string    `json:"schema"`
	Name                    string    `json:"name"`
	Oid                     flexInt   `json:"oid"`
	RelKind                 string    `json:"relkind"`
	RLSEnabled              bool      `json:"rls_enabled"`
	RLSForced               bool      `json:"rls_forced"`
	AnonPrivileges          textArray `json:"anon_privileges"`
	AuthenticatedPrivileges textArray `json:"authenticated_privileges"`
	VectorColumns           textArray `json:"vector_columns"`
}

type policyRow struct {
	TableOid        flexInt   `json:"table_oid"`
	Name            string    `json:"name"`
	Command         string    `json:"command"`
	Permissive      bool      `json:"permissive"`
	Roles           textArray `json:"roles"`
	UsingExpression string    `json:"using_expression"`
	CheckExpression string    `json:"check_expression"`
}

// relKindDesc maps a pg_class.relkind code to the kind the schema reports.
func relKindDesc(code string) string {
	switch code {
	case "r":
		return "table"
	case "p":
		return "partitionedTable"
	default:
		return code
	}
}

// policyCommandDesc maps a pg_policy.polcmd code to the statement type it
// covers.
func policyCommandDesc(code string) string {
	switch code {
	case "*":
		return "ALL"
	case "r":
		return "SELECT"
	case "a":
		return "INSERT"
	case "w":
		return "UPDATE"
	case "d":
		return "DELETE"
	default:
		return code
	}
}

// mqlSupabaseProjectTableInternal keeps the project the table belongs to.
type mqlSupabaseProjectTableInternal struct {
	cacheProjectRef string
}

func (p *mqlSupabaseProject) tables() ([]any, error) {
	c := supabaseConn(p.MqlRuntime)
	var rows []tableRow
	if err := c.ReadOnlyQuery(context.Background(), p.Ref.Data, tablesQuery, &rows); err != nil {
		return nil, connection.Classify(err)
	}

	res := []any{}
	for _, row := range rows {
		obj, err := CreateResource(p.MqlRuntime, "supabase.project.table", map[string]*llx.RawData{
			"__id":                    llx.StringData(p.Ref.Data + "/table/" + itoa(int64(row.Oid))),
			"schema":                  llx.StringData(row.Schema),
			"name":                    llx.StringData(row.Name),
			"oid":                     llx.IntData(int64(row.Oid)),
			"kind":                    llx.StringData(relKindDesc(row.RelKind)),
			"rowSecurityEnabled":      llx.BoolData(row.RLSEnabled),
			"rowSecurityForced":       llx.BoolData(row.RLSForced),
			"anonPrivileges":          llx.ArrayData(strSliceToAny(row.AnonPrivileges), types.String),
			"authenticatedPrivileges": llx.ArrayData(strSliceToAny(row.AuthenticatedPrivileges), types.String),
			"vectorColumns":           llx.ArrayData(strSliceToAny(row.VectorColumns), types.String),
		})
		if err != nil {
			return nil, err
		}
		table := obj.(*mqlSupabaseProjectTable)
		table.cacheProjectRef = p.Ref.Data
		res = append(res, table)
	}
	return res, nil
}

// policiesFor returns the policies attached to the table with the given oid.
// All policies of the project are read in one query on first use and
// grouped by table, so walking the policies of every table costs one request.
func (p *mqlSupabaseProject) policiesFor(oid int64) ([]policyRow, error) {
	p.policiesLock.Lock()
	defer p.policiesLock.Unlock()
	if !p.policiesFetched {
		c := supabaseConn(p.MqlRuntime)
		var rows []policyRow
		if err := c.ReadOnlyQuery(context.Background(), p.Ref.Data, policiesQuery, &rows); err != nil {
			return nil, connection.Classify(err)
		}
		p.policiesByOid = groupPolicies(rows)
		p.policiesFetched = true
	}
	return p.policiesByOid[oid], nil
}

// groupPolicies indexes policy rows by the oid of their table.
func groupPolicies(rows []policyRow) map[int64][]policyRow {
	out := map[int64][]policyRow{}
	for _, row := range rows {
		out[int64(row.TableOid)] = append(out[int64(row.TableOid)], row)
	}
	return out
}

func (t *mqlSupabaseProjectTable) id() (string, error) {
	return t.cacheProjectRef + "/table/" + itoa(t.Oid.Data), nil
}

func (t *mqlSupabaseProjectTable) getProject() (*mqlSupabaseProject, error) {
	project, err := projectByRef(t.MqlRuntime, t.cacheProjectRef)
	if err != nil {
		return nil, err
	}
	if project == nil {
		return nil, fmt.Errorf("supabase.project with ref %q not found", t.cacheProjectRef)
	}
	return project, nil
}

func (t *mqlSupabaseProjectTable) exposed() (bool, error) {
	project, err := t.getProject()
	if err != nil {
		return false, err
	}
	settings := project.GetSettings()
	if settings.Error != nil {
		return false, settings.Error
	}
	api := settings.Data.GetApi()
	if api.Error != nil {
		return false, api.Error
	}
	return slices.Contains(api.Data.DbSchema.Data, any(t.Schema.Data)), nil
}

func (t *mqlSupabaseProjectTable) policies() ([]any, error) {
	project, err := t.getProject()
	if err != nil {
		return nil, err
	}
	rows, err := project.policiesFor(t.Oid.Data)
	if err != nil {
		return nil, err
	}

	res := []any{}
	for _, row := range rows {
		obj, err := CreateResource(t.MqlRuntime, "supabase.project.rlsPolicy", map[string]*llx.RawData{
			"__id":            llx.StringData(t.cacheProjectRef + "/table/" + itoa(t.Oid.Data) + "/policy/" + row.Name),
			"name":            llx.StringData(row.Name),
			"command":         llx.StringData(policyCommandDesc(row.Command)),
			"permissive":      llx.BoolData(row.Permissive),
			"roles":           llx.ArrayData(strSliceToAny(row.Roles), types.String),
			"usingExpression": llx.StringData(row.UsingExpression),
			"checkExpression": llx.StringData(row.CheckExpression),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}
