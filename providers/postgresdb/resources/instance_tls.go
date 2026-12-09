// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
)

// Releases that added the TLS settings read below.
const (
	pgVersion12 = 120000 // ssl_min_protocol_version, ssl_max_protocol_version, ssl_library
	pgVersion18 = 180000 // ssl_tls13_ciphers, ssl_groups (renamed from ssl_ecdh_curve)
)

// pgTLSSettingNames are the pg_settings rows behind the TLS fields.
var pgTLSSettingNames = []string{
	"ssl_min_protocol_version",
	"ssl_max_protocol_version",
	"ssl_ciphers",
	"ssl_tls13_ciphers",
	"ssl_groups",
	"ssl_ecdh_curve",
	"ssl_prefer_server_ciphers",
	"ssl_library",
}

var pgTLSSettingsQuery = "SELECT name, setting FROM pg_catalog.pg_settings WHERE name IN ('" +
	strings.Join(pgTLSSettingNames, "', '") + "')"

// pgTLSSettings holds the TLS rows of pg_settings the session could see.
type pgTLSSettings struct {
	values map[string]string
	// versionNum is the server_version_num; 0 when it could not be read.
	versionNum int
	// canReadAll is false when superuser-only settings are hidden from the
	// session.
	canReadAll bool
}

// get returns a setting the server has from minVersion on. A row that is
// missing because the server predates the setting is NotApplicable; one
// hidden from a role that cannot read superuser-only settings is Forbidden.
// The TLS fields are new, so a refusal is an error whatever StructuredErrors
// says.
func (s *pgTLSSettings) get(name string, minVersion int) (string, error) {
	if s.versionNum != 0 && s.versionNum < minVersion {
		return "", llx.NotApplicable(fmt.Errorf("%s requires PostgreSQL %d or later", name, minVersion/10000))
	}
	if v, ok := s.values[name]; ok {
		return v, nil
	}
	if !s.canReadAll {
		return "", llx.Forbidden(fmt.Errorf("%s is a superuser-only setting; reading it needs superuser or membership in pg_read_all_settings", name),
			llx.WithPermissions("pg_read_all_settings"))
	}
	return "", fmt.Errorf("setting %s not found in pg_settings", name)
}

// groups returns the key exchange groups: ssl_groups from PostgreSQL 18,
// ssl_ecdh_curve before it.
func (s *pgTLSSettings) groups() ([]any, error) {
	name := "ssl_ecdh_curve"
	if s.versionNum == 0 || s.versionNum >= pgVersion18 {
		name = "ssl_groups"
	}
	v, err := s.get(name, 0)
	if err != nil {
		return nil, err
	}
	return splitOpenSSLList(v), nil
}

// splitOpenSSLList splits a colon-separated OpenSSL list (groups, TLS 1.3
// suites) into its entries, dropping empty ones.
func splitOpenSSLList(v string) []any {
	res := []any{}
	for _, part := range strings.Split(v, ":") {
		if part = strings.TrimSpace(part); part != "" {
			res = append(res, part)
		}
	}
	return res
}

// readPgTLSRows collects pgTLSSettingsQuery rows into a name/value map.
func readPgTLSRows(rows pgRowScanner) (map[string]string, error) {
	res := map[string]string{}
	for rows.Next() {
		var name, setting string
		if err := rows.Scan(&name, &setting); err != nil {
			return nil, err
		}
		res[name] = setting
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return res, nil
}

// tlsSettings reads the TLS settings once for all the fields that need them.
// The error is kept with the value, so a failed read is not retried by every
// field.
func (r *mqlPostgresdbInstance) tlsSettings() (*pgTLSSettings, error) {
	r.tlsLock.Lock()
	defer r.tlsLock.Unlock()
	if r.tlsFetched {
		return r.tlsState, r.tlsErr
	}
	r.tlsFetched = true
	r.tlsState, r.tlsErr = r.fetchTLSSettings()
	return r.tlsState, r.tlsErr
}

func (r *mqlPostgresdbInstance) fetchTLSSettings() (*pgTLSSettings, error) {
	conn := pgConnection(r.MqlRuntime)
	versionNum, err := conn.ServerVersionNum()
	if err != nil {
		versionNum = 0
	}
	pool, err := pgPool(r.MqlRuntime, "")
	if err != nil {
		return nil, err
	}
	s := &pgTLSSettings{versionNum: versionNum}
	if err := pool.QueryRow(pgContext(), canReadAllSettingsQuery).Scan(&s.canReadAll); err != nil {
		return nil, err
	}
	rows, err := pool.Query(pgContext(), pgTLSSettingsQuery)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	s.values, err = readPgTLSRows(rows)
	if err != nil {
		return nil, err
	}
	return s, nil
}

// tlsSetting reads one TLS setting the server has from minVersion on.
func (r *mqlPostgresdbInstance) tlsSetting(name string, minVersion int) (string, error) {
	s, err := r.tlsSettings()
	if err != nil {
		return "", err
	}
	return s.get(name, minVersion)
}

func (r *mqlPostgresdbInstance) sslMinProtocolVersion() (string, error) {
	return r.tlsSetting("ssl_min_protocol_version", pgVersion12)
}

func (r *mqlPostgresdbInstance) sslMaxProtocolVersion() (string, error) {
	return r.tlsSetting("ssl_max_protocol_version", pgVersion12)
}

func (r *mqlPostgresdbInstance) sslCiphers() (string, error) {
	return r.tlsSetting("ssl_ciphers", 0)
}

func (r *mqlPostgresdbInstance) sslTls13Ciphers() ([]any, error) {
	v, err := r.tlsSetting("ssl_tls13_ciphers", pgVersion18)
	if err != nil {
		return nil, err
	}
	return splitOpenSSLList(v), nil
}

func (r *mqlPostgresdbInstance) sslGroups() ([]any, error) {
	s, err := r.tlsSettings()
	if err != nil {
		return nil, err
	}
	return s.groups()
}

func (r *mqlPostgresdbInstance) sslPreferServerCiphers() (bool, error) {
	v, err := r.tlsSetting("ssl_prefer_server_ciphers", 0)
	if err != nil {
		return false, err
	}
	switch v {
	case "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, errors.New("unexpected ssl_prefer_server_ciphers value " + v)
}

func (r *mqlPostgresdbInstance) sslLibrary() (string, error) {
	return r.tlsSetting("ssl_library", pgVersion12)
}
