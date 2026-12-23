// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"reflect"
	"testing"
)

// requestError is a server error with a CQL error code.
type requestError struct{ code int }

func (e requestError) Code() int       { return e.code }
func (e requestError) Message() string { return "synthetic" }
func (e requestError) Error() string   { return "synthetic" }

// Synthetic: rows of system.config, whose values are JSON as the table's source
// writes them.
func TestScyllaSecurityArgs(t *testing.T) {
	t.Run("secured", func(t *testing.T) {
		args, err := scyllaSecurityArgs(map[string]string{
			"authenticator":             `"PasswordAuthenticator"`,
			"authorizer":                `"org.apache.cassandra.auth.CassandraAuthorizer"`,
			"role_manager":              `"org.apache.cassandra.auth.CassandraRoleManager"`,
			"client_encryption_options": `{"enabled":"True","certificate":"/etc/scylla/db.crt","require_client_auth":"optional"}`,
			"server_encryption_options": `{"internode_encryption":"all","require_client_auth":"true"}`,
			"audit":                     `"syslog, table"`,
			// Measured: scylla:2025.1 container, 2026-12-22.
			"rpc_address":           `"172.17.0.5"`,
			"native_transport_port": `9042`,
		})
		if err != nil {
			t.Fatal(err)
		}
		for field, want := range map[string]any{
			"authenticator":                               "PasswordAuthenticator",
			"authenticationEnabled":                       true,
			"authorizer":                                  "org.apache.cassandra.auth.CassandraAuthorizer",
			"authorizationEnabled":                        true,
			"roleManager":                                 "org.apache.cassandra.auth.CassandraRoleManager",
			"networkAuthorizer":                           nil,
			"nativeTransportAddress":                      "172.17.0.5",
			"nativeTransportPort":                         int64(9042),
			"clientEncryptionEnabled":                     true,
			"clientEncryptionRequireClientAuth":           "optional",
			"internodeEncryption":                         "all",
			"internodeEncryptionRequireClientAuth":        "true",
			"auditLoggingEnabled":                         true,
			"clientEncryptionProtocol":                    nil,
			"clientEncryptionOptional":                    nil,
			"clientEncryptionRequireEndpointVerification": nil,
			"transparentDataEncryptionEnabled":            nil,
		} {
			checkRaw(t, args, field, want)
		}
	})

	t.Run("defaults", func(t *testing.T) {
		args, err := scyllaSecurityArgs(map[string]string{
			"authenticator":             `"org.apache.cassandra.auth.AllowAllAuthenticator"`,
			"authorizer":                `"AllowAllAuthorizer"`,
			"client_encryption_options": `{}`,
			"server_encryption_options": `{}`,
			"audit":                     `"none"`,
		})
		if err != nil {
			t.Fatal(err)
		}
		for field, want := range map[string]any{
			"authenticationEnabled":             false,
			"authorizationEnabled":              false,
			"roleManager":                       nil,
			"clientEncryptionEnabled":           false,
			"clientEncryptionRequireClientAuth": "false",
			"internodeEncryption":               "none",
			"auditLoggingEnabled":               false,
		} {
			checkRaw(t, args, field, want)
		}
	})

	t.Run("transitional classes enforce nothing", func(t *testing.T) {
		args, err := scyllaSecurityArgs(map[string]string{
			"authenticator": `"com.scylladb.auth.TransitionalAuthenticator"`,
			"authorizer":    `"com.scylladb.auth.TransitionalAuthorizer"`,
		})
		if err != nil {
			t.Fatal(err)
		}
		checkRaw(t, args, "authenticationEnabled", false)
		checkRaw(t, args, "authorizationEnabled", false)
	})

	t.Run("nothing reported", func(t *testing.T) {
		args, err := scyllaSecurityArgs(map[string]string{})
		if err != nil {
			t.Fatal(err)
		}
		for field, v := range args {
			if v.Value != nil {
				t.Errorf("%s = %#v, want null", field, v.Value)
			}
		}
	})

	t.Run("not JSON", func(t *testing.T) {
		if _, err := scyllaSecurityArgs(map[string]string{"authenticator": "PasswordAuthenticator"}); err == nil {
			t.Error("a value that is not JSON was read")
		}
	})
}

func TestReadScyllaRoles(t *testing.T) {
	type result struct {
		rows []roleRow
		err  error
	}
	var (
		missing = result{err: requestError{0x2200}}
		denied  = result{err: &refusedRead{error: requestError{0x2100}, permission: "SELECT ON system.roles"}}
		empty   = result{}
		current = result{rows: []roleRow{{name: "current"}}}
		old     = result{rows: []roleRow{{name: "old"}}}
	)
	for _, tc := range []struct {
		name          string
		system, auth  result
		keyspace      string
		wantRows      []roleRow
		wantErr       bool
		wantOnlyFirst bool
	}{
		{name: "current table", system: current, auth: old, keyspace: "system", wantRows: current.rows, wantOnlyFirst: true},
		{name: "before 6.0", system: missing, auth: old, keyspace: "system_auth", wantRows: old.rows},
		{name: "not migrated yet", system: empty, auth: old, keyspace: "system_auth", wantRows: old.rows},
		{name: "no roles", system: empty, auth: missing, keyspace: "system"},
		{name: "refused", system: denied, auth: old, wantErr: true, wantOnlyFirst: true},
		{name: "old table refused", system: missing, auth: denied, wantErr: true},
		{name: "neither table", system: missing, auth: missing, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var asked []string
			keyspace, rows, err := readScyllaRoles(func(ks string) ([]roleRow, error) {
				asked = append(asked, ks)
				if ks == "system" {
					return tc.system.rows, tc.system.err
				}
				return tc.auth.rows, tc.auth.err
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
			if tc.wantOnlyFirst != (len(asked) == 1) {
				t.Errorf("read %v", asked)
			}
			if tc.wantErr {
				return
			}
			if keyspace != tc.keyspace || !reflect.DeepEqual(rows, tc.wantRows) {
				t.Errorf("got %s %v, want %s %v", keyspace, rows, tc.keyspace, tc.wantRows)
			}
		})
	}

	_, _, err := readScyllaRoles(func(string) ([]roleRow, error) { return nil, denied.err })
	if e, ok := errors.AsType[*refusedRead](err); !ok || e.permission != "SELECT ON system.roles" {
		t.Errorf("refusal = %v, want the grant it needs", err)
	}
}

func TestVerifySHA512Crypt(t *testing.T) {
	for _, tc := range []struct {
		name, password, hash string
		match, known         bool
	}{
		// From the test vectors of the SHA-crypt specification.
		{"specification", "Hello world!", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1", true, true},
		{"rounds and long salt", "Hello world!", "$6$rounds=10000$saltstringsaltstring$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.", true, true},
		{"wrong password", "Hello world", "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1", false, true},
		{"too many rounds", "x", "$6$rounds=999999999$salt$abc", false, false},
		{"no digest", "x", "$6$salt", false, false},
	} {
		if match, known := verifySHA512Crypt(tc.password, tc.hash); match != tc.match || known != tc.known {
			t.Errorf("%s: got %v, %v, want %v, %v", tc.name, match, known, tc.match, tc.known)
		}
	}
}
