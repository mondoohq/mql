// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// initMysqldbInstance fetches the server's core metadata once and populates the
// instance resource. Collections resolve lazily through their accessors.
func initMysqldbInstance(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 3 {
		return args, nil, nil
	}

	conn := mysqldbConnection(runtime)
	serverID, err := conn.ServerID()
	if err != nil {
		return nil, nil, err
	}
	flavor, err := conn.Flavor()
	if err != nil {
		return nil, nil, err
	}
	db, err := conn.Client()
	if err != nil {
		return nil, nil, err
	}

	var version, versionComment string
	if err := db.QueryRowContext(mysqldbContext(), "SELECT @@version, @@version_comment").Scan(&version, &versionComment); err != nil {
		return nil, nil, err
	}
	var serverUUID string
	// @@server_uuid may not exist on older MariaDB; ignore the error.
	_ = db.QueryRowContext(mysqldbContext(), "SELECT @@server_uuid").Scan(&serverUUID)

	vars := map[string]string{}
	rows, err := db.QueryContext(mysqldbContext(),
		`SHOW GLOBAL VARIABLES WHERE Variable_name IN
		 ('have_ssl','require_secure_transport','tls_version','sql_mode',
		  'secure_file_priv','local_infile','bind_address','ssl_cipher',
		  'tls_ciphersuites')`)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			rows.Close()
			return nil, nil, err
		}
		vars[strings.ToLower(name)] = value
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	// SHOW GLOBAL VARIABLES prints NULL as an empty string, and NULL (the
	// compiled-in default applies) differs from an explicit empty value
	// (tls_ciphersuites = '' disables TLSv1.3). @@global tells them apart, but
	// errors on a variable the server does not have (MariaDB has no
	// tls_ciphersuites), so only the variables SHOW listed are read.
	_, hasSSLCipher := vars["ssl_cipher"]
	_, hasTLSSuites := vars["tls_ciphersuites"]
	var sslCipher, tlsSuites sql.NullString
	switch {
	case hasSSLCipher && hasTLSSuites:
		err = db.QueryRowContext(mysqldbContext(), "SELECT @@global.ssl_cipher, @@global.tls_ciphersuites").Scan(&sslCipher, &tlsSuites)
	case hasSSLCipher:
		err = db.QueryRowContext(mysqldbContext(), "SELECT @@global.ssl_cipher").Scan(&sslCipher)
	case hasTLSSuites:
		err = db.QueryRowContext(mysqldbContext(), "SELECT @@global.tls_ciphersuites").Scan(&tlsSuites)
	}
	if err != nil {
		return nil, nil, err
	}
	sslCiphers := splitCipherList(sslCipher.String, ":, \t")
	tlsCiphersuites := splitCipherList(tlsSuites.String, ":")

	args["__id"] = llx.StringData(serverID)
	args["version"] = llx.StringData(version)
	args["versionComment"] = llx.StringData(versionComment)
	args["flavor"] = llx.StringData(flavor)
	args["serverUuid"] = llx.StringData(serverUUID)
	haveSSL, haveSSLSet := vars["have_ssl"]
	var channelEnabled, sessionTLS string
	if !haveSSLSet {
		// MySQL 8.4 removed have_ssl. tls_channel_status reports whether the
		// main channel has TLS (it needs SELECT on the table); otherwise this
		// session's own TLS version shows that the server offers TLS.
		err := db.QueryRowContext(mysqldbContext(),
			`SELECT VALUE FROM performance_schema.tls_channel_status
			 WHERE CHANNEL = 'mysql_main' AND PROPERTY = 'Enabled'`).Scan(&channelEnabled)
		if err != nil && !errors.Is(err, sql.ErrNoRows) && !isMissingTable(err) && !isAccessDenied(err) {
			return nil, nil, err
		}
		if channelEnabled == "" {
			var name string
			err := db.QueryRowContext(mysqldbContext(), "SHOW SESSION STATUS LIKE 'Ssl_version'").Scan(&name, &sessionTLS)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return nil, nil, err
			}
		}
	}
	args["ssl"] = llx.BoolData(sslAvailable(haveSSL, haveSSLSet, channelEnabled, sessionTLS))
	args["requireSecureTransport"] = llx.BoolData(isYes(vars["require_secure_transport"]))
	args["tlsVersion"] = llx.StringData(vars["tls_version"])
	args["sslCiphers"] = llx.ArrayData(sslCiphers, types.String)
	args["sslCipherConfigured"] = llx.BoolData(sslCipher.Valid)
	args["tlsCiphersuites"] = llx.ArrayData(tlsCiphersuites, types.String)
	args["tlsCiphersuitesConfigured"] = llx.BoolData(tlsSuites.Valid)
	args["sqlMode"] = llx.StringData(vars["sql_mode"])
	args["secureFilePriv"] = llx.StringData(vars["secure_file_priv"])
	args["localInfile"] = llx.BoolData(isYes(vars["local_infile"]))
	args["bindAddress"] = llx.StringData(vars["bind_address"])
	return args, nil, nil
}

func (r *mqlMysqldbInstance) variables() ([]any, error) {
	db, err := mysqldbClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(mysqldbContext(), "SHOW GLOBAL VARIABLES")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []any{}
	for rows.Next() {
		var name, value string
		if err := rows.Scan(&name, &value); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "mysqldb.variable", map[string]*llx.RawData{
			"__id":  llx.StringData(r.__id + "/var/" + name),
			"name":  llx.StringData(name),
			"value": llx.StringData(value),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

func (r *mqlMysqldbInstance) plugins() ([]any, error) {
	db, err := mysqldbClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(mysqldbContext(),
		`SELECT PLUGIN_NAME, PLUGIN_STATUS, PLUGIN_TYPE,
			COALESCE(PLUGIN_LIBRARY, ''), COALESCE(PLUGIN_LICENSE, '')
		 FROM information_schema.PLUGINS ORDER BY PLUGIN_NAME`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	list := []any{}
	for rows.Next() {
		var name, status, typ, library, license string
		if err := rows.Scan(&name, &status, &typ, &library, &license); err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "mysqldb.plugin", map[string]*llx.RawData{
			"__id":    llx.StringData(pluginResourceID(r.__id, name, typ)),
			"name":    llx.StringData(name),
			"status":  llx.StringData(status),
			"type":    llx.StringData(typ),
			"library": llx.StringData(library),
			"license": llx.StringData(license),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

func (r *mqlMysqldbInstance) components() ([]any, error) {
	conn := mysqldbConnection(r.MqlRuntime)
	if ok, err := conn.HasRolesAndComponents(); err != nil {
		return nil, err
	} else if !ok {
		return []any{}, nil
	}
	db, err := conn.Client()
	if err != nil {
		return nil, err
	}
	// mysql.component is MySQL 8+ only; MariaDB has no such table, so a
	// missing table means no components. A refusal is not an answer.
	rows, err := db.QueryContext(mysqldbContext(), "SELECT component_urn FROM mysql.component")
	if err != nil {
		if isMissingTable(err) {
			return []any{}, nil
		}
		if isAccessDenied(err) {
			return refusedList(err, "SELECT ON mysql.component")
		}
		return nil, err
	}
	defer rows.Close()

	var urns []string
	for rows.Next() {
		var urn string
		if err := rows.Scan(&urn); err != nil {
			return nil, err
		}
		urns = append(urns, urn)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	keyring, ok, err := activeKeyringComponent(db)
	if err != nil {
		return nil, err
	}
	if ok && !slices.Contains(urns, keyring) {
		urns = append(urns, keyring)
	}

	list := []any{}
	for _, urn := range urns {
		res, err := CreateResource(r.MqlRuntime, "mysqldb.component", map[string]*llx.RawData{
			"__id": llx.StringData(r.__id + "/component/" + urn),
			"name": llx.StringData(componentName(urn)),
			"urn":  llx.StringData(urn),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

func (r *mqlMysqldbInstance) replicationChannels() ([]any, error) {
	if r.Flavor.Data == "mariadb" {
		return r.mariadbReplicationChannels()
	}
	db, err := mysqldbClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	// performance_schema.replication_connection_configuration is MySQL/Percona;
	// MariaDB exposes replication state differently. A missing table means no
	// channels. A refusal is not an answer. The columns are read by name: the
	// TLS ones were added across 5.7 and 8.0 releases.
	rows, err := db.QueryContext(mysqldbContext(),
		`SELECT * FROM performance_schema.replication_connection_configuration`)
	if err != nil {
		if isMissingTable(err) {
			return []any{}, nil
		}
		if isAccessDenied(err) {
			return refusedList(err, "SELECT ON performance_schema.replication_connection_configuration")
		}
		return nil, err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	list := []any{}
	for rows.Next() {
		row, err := scanNamedRow(rows, cols)
		if err != nil {
			return nil, err
		}
		res, err := r.newReplicationChannel(mysqlChannelFromConfiguration(row))
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

// scanNamedRow scans the current row into a map keyed by column name.
func scanNamedRow(rows *sql.Rows, cols []string) (map[string]sql.NullString, error) {
	vals := make([]sql.NullString, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return nil, err
	}
	row := make(map[string]sql.NullString, len(cols))
	for i, c := range cols {
		row[c] = vals[i]
	}
	return row, nil
}

// mysqlChannelFromConfiguration maps one row of
// performance_schema.replication_connection_configuration, keyed by column
// name, to a channel. TLS_VERSION and TLS_CIPHERSUITES stay invalid when the
// server has no such column.
func mysqlChannelFromConfiguration(row map[string]sql.NullString) replicationChannelRow {
	return replicationChannelRow{
		channel:             row["CHANNEL_NAME"].String,
		host:                row["HOST"].String,
		sslAllowed:          isYes(row["SSL_ALLOWED"].String),
		sslVerifyServerCert: isYes(row["SSL_VERIFY_SERVER_CERTIFICATE"].String),
		sslCipher:           row["SSL_CIPHER"].String,
		sslCert:             row["SSL_CERTIFICATE"].String,
		sslKey:              row["SSL_KEY"].String,
		sslCaFile:           row["SSL_CA_FILE"].String,
		sslCaPath:           row["SSL_CA_PATH"].String,
		sslCrlFile:          row["SSL_CRL_FILE"].String,
		sslCrlPath:          row["SSL_CRL_PATH"].String,
		tlsVersion:          row["TLS_VERSION"],
		tlsCiphersuites:     row["TLS_CIPHERSUITES"],
		hasTLSCiphersuites:  hasColumn(row, "TLS_CIPHERSUITES"),
	}
}

func hasColumn(row map[string]sql.NullString, col string) bool {
	_, ok := row[col]
	return ok
}

func (r *mqlMysqldbInstance) newReplicationChannel(ch replicationChannelRow) (plugin.Resource, error) {
	args := map[string]*llx.RawData{
		"__id":                llx.StringData(r.__id + "/replchannel/" + ch.channel),
		"channel":             llx.StringData(ch.channel),
		"sourceHost":          llx.StringData(ch.host),
		"sslAllowed":          llx.BoolData(ch.sslAllowed),
		"sslVerifyServerCert": llx.BoolData(ch.sslVerifyServerCert),
		"sslCipher":           llx.StringData(ch.sslCipher),
		"sslCiphers":          llx.ArrayData(splitCipherList(ch.sslCipher, ":, \t"), types.String),
		"sslCert":             llx.StringData(ch.sslCert),
		"sslKey":              llx.StringData(ch.sslKey),
		"sslCaFile":           llx.StringData(ch.sslCaFile),
		"sslCaPath":           llx.StringData(ch.sslCaPath),
		"sslCrlFile":          llx.StringData(ch.sslCrlFile),
		"sslCrlPath":          llx.StringData(ch.sslCrlPath),
	}
	if ch.tlsVersion.Valid {
		args["tlsVersions"] = llx.ArrayData(splitCipherList(ch.tlsVersion.String, ","), types.String)
	} else {
		args["tlsVersions"] = llx.NilData
	}
	if ch.hasTLSCiphersuites {
		args["tlsCiphersuites"] = llx.ArrayData(splitCipherList(ch.tlsCiphersuites.String, ":"), types.String)
		args["tlsCiphersuitesConfigured"] = llx.BoolData(ch.tlsCiphersuites.Valid)
	} else {
		args["tlsCiphersuites"] = llx.NilData
		args["tlsCiphersuitesConfigured"] = llx.NilData
	}
	return CreateResource(r.MqlRuntime, "mysqldb.replicationChannel", args)
}

// sslAvailable reports whether the server accepts TLS connections. have_ssl
// answers it where the variable exists (it was removed in MySQL 8.4). Without
// it, performance_schema.tls_channel_status says whether the mysql_main
// channel has TLS enabled. Current_tls_cert is not used: it keeps the
// configured file name while TLS is disabled. When the channel status is
// unreadable, a TLS version on this session proves TLS is on.
func sslAvailable(haveSSL string, haveSSLSet bool, channelEnabled, sessionTLSVersion string) bool {
	if haveSSLSet {
		return isYes(haveSSL)
	}
	if channelEnabled != "" {
		return isYes(strings.ToUpper(channelEnabled))
	}
	return sessionTLSVersion != ""
}

// splitCipherList splits a cipher variable into its entries, dropping the
// empty ones and surrounding whitespace, so an unset or empty variable is an
// empty list. OpenSSL accepts colons, commas, and spaces between ssl_cipher
// entries, while tls_ciphersuites is colon-separated. Keywords and modifiers
// (HIGH, !aNULL, @STRENGTH) are kept as written: expanding them needs the
// server's own OpenSSL build.
func splitCipherList(value, separators string) []any {
	list := []any{}
	for _, entry := range strings.FieldsFunc(value, func(r rune) bool {
		return strings.ContainsRune(separators, r)
	}) {
		if entry = strings.TrimSpace(entry); entry != "" {
			list = append(list, entry)
		}
	}
	return list
}

// keyringComponent reads the rows of performance_schema.keyring_component_status
// (STATUS_KEY to STATUS_VALUE). A keyring component is loaded through the
// server's manifest file rather than INSTALL COMPONENT, so mysql.component does
// not list it. It returns the component's URN when one is active.
func keyringComponent(status map[string]string) (string, bool) {
	name := status["Component_name"]
	if name == "" || !strings.EqualFold(status["Component_status"], "Active") {
		return "", false
	}
	return "file://" + name, true
}

// componentName derives the short name from a component URN, for example
// validate_password from file://component_validate_password.
func componentName(urn string) string {
	name := urn
	if _, after, ok := strings.CutLast(name, "/"); ok {
		name = after
	}
	return strings.TrimPrefix(name, "component_")
}

// activeKeyringComponent returns the URN of the keyring component loaded
// through the manifest, if any. The status table exists from MySQL 8.0.24.
func activeKeyringComponent(db *sql.DB) (string, bool, error) {
	status, err := readKeyringComponentStatus(db)
	if err != nil {
		if isAccessDenied(err) {
			if plugin.StructuredErrors() {
				return "", false, llx.Forbidden(err, llx.WithPermissions(keyringStatusPermission))
			}
			return "", false, nil
		}
		return "", false, err
	}
	urn, ok := keyringComponent(status)
	return urn, ok, nil
}

// replicationChannelRow is one replication source connection.
type replicationChannelRow struct {
	channel, host                         string
	sslAllowed, sslVerifyServerCert       bool
	sslCipher, sslCert, sslKey, sslCaFile string
	sslCaPath, sslCrlFile, sslCrlPath     string
	// TLS_VERSION; invalid where the server has no such setting (MariaDB)
	tlsVersion sql.NullString
	// TLS_CIPHERSUITES, where NULL means the default suites;
	// hasTLSCiphersuites is false where the server has no such column
	tlsCiphersuites    sql.NullString
	hasTLSCiphersuites bool
}

// mariadbChannelFromStatus maps one row of SHOW ALL SLAVES STATUS, keyed by
// column name, to a channel. The column set grows between MariaDB releases,
// so columns are read by name. The default (unnamed) connection has an empty
// Connection_name.
func mariadbChannelFromStatus(row map[string]string) replicationChannelRow {
	return replicationChannelRow{
		channel:             row["Connection_name"],
		host:                row["Master_Host"],
		sslAllowed:          isYes(strings.ToUpper(row["Master_SSL_Allowed"])),
		sslVerifyServerCert: isYes(strings.ToUpper(row["Master_SSL_Verify_Server_Cert"])),
		sslCipher:           row["Master_SSL_Cipher"],
		sslCert:             row["Master_SSL_Cert"],
		sslKey:              row["Master_SSL_Key"],
		sslCaFile:           row["Master_SSL_CA_File"],
		sslCaPath:           row["Master_SSL_CA_Path"],
		sslCrlFile:          row["Master_SSL_Crl"],
		sslCrlPath:          row["Master_SSL_Crlpath"],
	}
}

// mariadbReplicationChannels reads MariaDB's replication connections. MariaDB
// does not populate performance_schema.replication_connection_configuration;
// SHOW ALL SLAVES STATUS lists every named connection.
func (r *mqlMysqldbInstance) mariadbReplicationChannels() ([]any, error) {
	db, err := mysqldbClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	// SHOW ALL REPLICAS STATUS is the 10.5.1+ name; earlier servers reject it
	// with a syntax error and know only SHOW ALL SLAVES STATUS. The columns
	// keep their Master_* names under both.
	rows, err := db.QueryContext(mysqldbContext(), "SHOW ALL REPLICAS STATUS")
	if isSyntaxError(err) {
		rows, err = db.QueryContext(mysqldbContext(), "SHOW ALL SLAVES STATUS")
	}
	if err != nil {
		if isAccessDenied(err) {
			// v13 read the empty performance_schema table and returned no
			// channels for every caller
			if !plugin.StructuredErrors() {
				return []any{}, nil
			}
			return nil, llx.Forbidden(err, llx.WithPermissions("SLAVE MONITOR ON *.*"))
		}
		return nil, err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	list := []any{}
	for rows.Next() {
		vals := make([]sql.NullString, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make(map[string]string, len(cols))
		for i, c := range cols {
			row[c] = vals[i].String
		}
		res, err := r.newReplicationChannel(mariadbChannelFromStatus(row))
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, rows.Err()
}

const tlsChannelStatusPermission = "SELECT ON performance_schema.tls_channel_status"

func (r *mqlMysqldbInstance) tlsChannels() ([]any, error) {
	db, err := mysqldbClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	// The table exists from MySQL 8.0.21; MariaDB has none.
	rows, err := db.QueryContext(mysqldbContext(),
		`SELECT CHANNEL, PROPERTY, VALUE FROM performance_schema.tls_channel_status`)
	if err != nil {
		if isMissingTable(err) {
			r.TlsChannels.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		if isAccessDenied(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions(tlsChannelStatusPermission))
		}
		return nil, err
	}
	defer rows.Close()

	var names []string
	channels := map[string]map[string]string{}
	for rows.Next() {
		var channel, property string
		var value sql.NullString
		if err := rows.Scan(&channel, &property, &value); err != nil {
			return nil, err
		}
		props, ok := channels[channel]
		if !ok {
			props = map[string]string{}
			channels[channel] = props
			names = append(names, channel)
		}
		props[property] = value.String
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	slices.Sort(names)

	list := []any{}
	for _, name := range names {
		args := tlsChannelArgs(name, channels[name])
		args["__id"] = llx.StringData(r.__id + "/tlsChannel/" + name)
		res, err := CreateResource(r.MqlRuntime, "mysqldb.tlsChannel", args)
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

// tlsChannelArgs maps the PROPERTY to VALUE rows of one channel in
// performance_schema.tls_channel_status to the tlsChannel fields.
func tlsChannelArgs(name string, props map[string]string) map[string]*llx.RawData {
	properties := make(map[string]any, len(props))
	for k, v := range props {
		properties[k] = v
	}
	return map[string]*llx.RawData{
		"name":                 llx.StringData(name),
		"enabled":              llx.BoolData(isYes(strings.ToUpper(props["Enabled"]))),
		"tlsVersions":          llx.ArrayData(splitCipherList(props["Current_tls_version"], ","), types.String),
		"sslCiphers":           llx.ArrayData(splitCipherList(props["Current_tls_cipher"], ":, \t"), types.String),
		"tlsCiphersuites":      llx.ArrayData(splitCipherList(props["Current_tls_ciphersuites"], ":"), types.String),
		"caFile":               llx.StringData(props["Current_tls_ca"]),
		"caPath":               llx.StringData(props["Current_tls_capath"]),
		"certFile":             llx.StringData(props["Current_tls_cert"]),
		"keyFile":              llx.StringData(props["Current_tls_key"]),
		"crlFile":              llx.StringData(props["Current_tls_crl"]),
		"crlPath":              llx.StringData(props["Current_tls_crlpath"]),
		"certificateNotBefore": llx.TimeDataPtr(parseCertificateTime(props["Ssl_server_not_before"])),
		"certificateNotAfter":  llx.TimeDataPtr(parseCertificateTime(props["Ssl_server_not_after"])),
		"properties":           llx.MapData(properties, types.String),
	}
}

// parseCertificateTime parses a certificate validity bound as the server
// prints it (OpenSSL's ASN1_TIME_print), for example "Dec  6 20:20:31 2036
// GMT". It returns nil for an empty value, which the server reports when the
// channel has no certificate loaded, and for a value in another format.
func parseCertificateTime(value string) *time.Time {
	if value == "" {
		return nil
	}
	t, err := time.Parse("Jan _2 15:04:05 2006 MST", value)
	if err != nil {
		return nil
	}
	t = t.UTC()
	return &t
}
