// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"database/sql"
	"fmt"
	"slices"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mysqldb/connection"
	"go.mondoo.com/mql/types"
)

func grantsVisible(a *connection.CallerAccess) bool {
	return a.GrantsVisible
}

func (r *mqlMysqldbInstance) schemas() ([]any, error) {
	if err := requireVisibility(r.MqlRuntime, (*connection.CallerAccess).CanListSchemas, "schema", "SHOW DATABASES ON *.*"); err != nil {
		return nil, err
	}
	db, err := mysqldbClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	serverID := r.__id
	rows, err := db.QueryContext(mysqldbContext(),
		`SELECT SCHEMA_NAME, COALESCE(DEFAULT_CHARACTER_SET_NAME, ''), COALESCE(DEFAULT_COLLATION_NAME, '')
		 FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []any{}
	for rows.Next() {
		var name, charset, collation string
		if err := rows.Scan(&name, &charset, &collation); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "mysqldb.schema", map[string]*llx.RawData{
			"__id":                llx.StringData(schemaResourceID(serverID, name)),
			"name":                llx.StringData(name),
			"defaultCharacterSet": llx.StringData(charset),
			"defaultCollation":    llx.StringData(collation),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

func (r *mqlMysqldbSchema) privileges() ([]any, error) {
	if err := requireVisibility(r.MqlRuntime, grantsVisible, "account's schema privileges", "SELECT ON mysql.*"); err != nil {
		return nil, err
	}
	return privilegesForSchema(r.MqlRuntime, r.__id, r.Name.Data)
}

func (r *mqlMysqldbSchema) routines() ([]any, error) {
	if err := requireVisibility(r.MqlRuntime, (*connection.CallerAccess).CanListRoutines, "routine", "SELECT ON *.*"); err != nil {
		return nil, err
	}
	db, err := mysqldbClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(mysqldbContext(),
		`SELECT ROUTINE_NAME, ROUTINE_TYPE, COALESCE(DEFINER, ''), COALESCE(SECURITY_TYPE, ''), COALESCE(IS_DETERMINISTIC, 'NO')
		 FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA = ? ORDER BY ROUTINE_NAME`, r.Name.Data)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []any{}
	for rows.Next() {
		var name, routineType, definer, securityType, deterministic string
		if err := rows.Scan(&name, &routineType, &definer, &securityType, &deterministic); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "mysqldb.routine", map[string]*llx.RawData{
			"__id":            llx.StringData(r.__id + "/routine/" + routineType + "/" + name),
			"name":            llx.StringData(name),
			"schema":          llx.StringData(r.Name.Data),
			"type":            llx.StringData(routineType),
			"definer":         llx.StringData(definer),
			"securityType":    llx.StringData(securityType),
			"isDeterministic": llx.BoolData(isYes(deterministic)),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

func (r *mqlMysqldbSchema) tables() ([]any, error) {
	if err := requireVisibility(r.MqlRuntime, (*connection.CallerAccess).CanListTables, "table", "SELECT ON *.*"); err != nil {
		return nil, err
	}
	db, err := mysqldbClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	// On MariaDB a table can be encrypted without saying so in its options
	// (innodb_encrypt_tables), so the tablespace's encryption state is read
	// from INNODB_TABLESPACES_ENCRYPTION, which needs PROCESS.
	mariadb := mysqldbConnection(r.MqlRuntime).IsMariaDB()
	var encryption tablespaceEncryption
	tablespaceExpr := "0"
	tablespaceJoin := ""
	if mariadb {
		tablespaceExpr = "COALESCE(e.ENCRYPTION_SCHEME > 0 AND e.CURRENT_KEY_VERSION > 0, 0)"
		tablespaceJoin = ` LEFT JOIN information_schema.INNODB_TABLESPACES_ENCRYPTION e
			ON e.NAME = CONCAT(t.TABLE_SCHEMA, '/', t.TABLE_NAME)`
	}
	// Read before the tables, so no call holds two connections of the pool.
	if !mariadb {
		version, err := mysqldbConnection(r.MqlRuntime).Version()
		if err != nil {
			return nil, err
		}
		if optionsOmitGeneralTablespaces(version) {
			if encryption, err = readGeneralTablespaceEncryption(db); err != nil {
				return nil, err
			}
		}
	}
	query := `SELECT t.TABLE_NAME, COALESCE(t.TABLE_TYPE, ''), COALESCE(t.ENGINE, ''), COALESCE(t.ROW_FORMAT, ''), COALESCE(t.CREATE_OPTIONS, ''), ` +
		tablespaceExpr + `
		 FROM information_schema.TABLES t` + tablespaceJoin + `
		 WHERE t.TABLE_SCHEMA = ? ORDER BY t.TABLE_NAME`
	rows, err := db.QueryContext(mysqldbContext(), query, r.Name.Data)
	if err != nil && mariadb && isAccessDenied(err) {
		if plugin.StructuredErrors() {
			return nil, llx.Forbidden(err, llx.WithPermissions(processPermission))
		}
		// v13 read the table options only: keep listing the tables without
		// PROCESS, and leave the encryption the options do not name unknown.
		encryption.refused = err
		rows, err = db.QueryContext(mysqldbContext(),
			`SELECT TABLE_NAME, COALESCE(TABLE_TYPE, ''), COALESCE(ENGINE, ''), COALESCE(ROW_FORMAT, ''), COALESCE(CREATE_OPTIONS, ''), 0
			 FROM information_schema.TABLES WHERE TABLE_SCHEMA = ? ORDER BY TABLE_NAME`, r.Name.Data)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	columns := &mysqlSchemaColumns{}
	list := []any{}
	for rows.Next() {
		var t tableRow
		var rowFormat string
		var tablespaceEncrypted int64
		if err := rows.Scan(&t.name, &t.tableType, &t.engine, &rowFormat, &t.createOptions, &tablespaceEncrypted); err != nil {
			return nil, err
		}
		t.schema = r.Name.Data
		t.tablespaceEncrypted = tablespaceEncrypted > 0
		res, err := CreateResource(r.MqlRuntime, "mysqldb.table", map[string]*llx.RawData{
			"__id":      llx.StringData(r.__id + "/table/" + t.name),
			"name":      llx.StringData(t.name),
			"schema":    llx.StringData(t.schema),
			"tableType": llx.StringData(t.tableType),
			"engine":    llx.StringData(t.engine),
			"rowFormat": llx.StringData(rowFormat),
			"encrypted": encryption.of(t),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlMysqldbTable).cacheSchemaColumns = columns
		list = append(list, res)
	}
	return list, rows.Err()
}

// processPermission is what InnoDB's information_schema tables need.
const processPermission = "PROCESS ON *.*"

// tableRow is one row of information_schema.TABLES. tablespaceEncrypted is
// set when MariaDB reports the table's tablespace encrypted.
type tableRow struct {
	schema, name, tableType, engine, createOptions string
	tablespaceEncrypted                            bool
}

// tablespaceEncryption is what the server says about the encryption of
// tablespaces that the options of their tables leave out.
type tablespaceEncryption struct {
	// general maps a table in a general tablespace, by its InnoDB name, to
	// whether that tablespace is encrypted
	general map[string]bool
	// refused is the server's refusal to list tablespaces, for lack of PROCESS
	refused error
}

// of builds the encrypted value of one table. A view stores nothing, so it is
// neither encrypted nor unencrypted. When the table's options do not say it is
// encrypted and its tablespace could not be read, the value is unknown: null,
// or with StructuredErrors the refusal (ADR 046).
func (e tablespaceEncryption) of(t tableRow) *llx.RawData {
	if strings.HasSuffix(t.tableType, "VIEW") {
		return llx.NilData
	}
	if t.tablespaceEncrypted || createOptionsEncrypted(t.createOptions) {
		return llx.BoolTrue
	}
	if !strings.EqualFold(t.engine, "InnoDB") {
		return llx.BoolFalse
	}
	if e.refused != nil {
		if plugin.StructuredErrors() {
			return &llx.RawData{Type: types.Bool, Error: llx.Forbidden(e.refused, llx.WithPermissions(processPermission))}
		}
		return llx.NilData
	}
	if len(e.general) == 0 {
		return llx.BoolFalse
	}
	name, ok := innodbTableName(t.schema, t.name)
	if !ok {
		return llx.NilData
	}
	return llx.BoolData(e.general[name])
}

// optionsOmitGeneralTablespaces reports whether a MySQL or Percona release
// leaves the encryption of a general tablespace out of the options of its
// tables. MySQL can encrypt a general tablespace from 8.0.13; from 8.0.16 a
// table in one carries the ENCRYPTION clause too, and ALTER TABLESPACE keeps
// it current. Percona 5.7 requires the clause on such a table.
func optionsOmitGeneralTablespaces(version string) bool {
	var major, minor, patch int
	if _, err := fmt.Sscanf(version, "%d.%d.%d", &major, &minor, &patch); err != nil {
		return false
	}
	return major == 8 && minor == 0 && patch >= 13 && patch < 16
}

// readGeneralTablespaceEncryption reads which tables live in a general
// tablespace and whether it is encrypted.
func readGeneralTablespaceEncryption(db *sql.DB) (tablespaceEncryption, error) {
	rows, err := db.QueryContext(mysqldbContext(),
		`SELECT t.NAME, COALESCE(s.ENCRYPTION, 'N')
		 FROM information_schema.INNODB_TABLES t
		 JOIN information_schema.INNODB_TABLESPACES s ON s.SPACE = t.SPACE
		 WHERE t.SPACE_TYPE = 'General'`)
	if err != nil {
		if isAccessDenied(err) {
			return tablespaceEncryption{refused: err}, nil
		}
		return tablespaceEncryption{}, err
	}
	defer rows.Close()
	general := map[string]bool{}
	for rows.Next() {
		var name, encryption string
		if err := rows.Scan(&name, &encryption); err != nil {
			return tablespaceEncryption{}, err
		}
		general[name] = isYes(encryption)
	}
	return tablespaceEncryption{general: general}, rows.Err()
}

// innodbTableName returns the name InnoDB gives a table: schema/table, with
// every character other than an ASCII letter, digit or underscore written as @
// and four hex digits. ok is false for a name with a character outside ASCII,
// some of which InnoDB writes in another form.
func innodbTableName(schema, table string) (name string, ok bool) {
	var b strings.Builder
	for i, part := range []string{schema, table} {
		if i > 0 {
			b.WriteByte('/')
		}
		for _, c := range part {
			switch {
			case c > 127:
				return "", false
			case c == '_', c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
				b.WriteRune(c)
			default:
				fmt.Fprintf(&b, "@%04x", c)
			}
		}
	}
	return b.String(), true
}

// createOptionsEncrypted reports whether information_schema.TABLES
// CREATE_OPTIONS declares the table encrypted: ENCRYPTION='Y' on MySQL and
// Percona 8, ENCRYPTION="Y" on 5.7, `ENCRYPTED`='YES' on MariaDB.
func createOptionsEncrypted(createOptions string) bool {
	o := strings.ToLower(createOptions)
	o = strings.NewReplacer("`", "", "'", "", `"`, "").Replace(o)
	return slices.ContainsFunc(strings.Fields(o), func(option string) bool {
		return option == "encryption=y" || option == "encrypted=yes"
	})
}

func (r *mqlMysqldbTable) privileges() ([]any, error) {
	if err := requireVisibility(r.MqlRuntime, grantsVisible, "account's table privileges", "SELECT ON mysql.*"); err != nil {
		return nil, err
	}
	return privilegesForTable(r.MqlRuntime, r.__id, r.Schema.Data, r.Name.Data)
}
