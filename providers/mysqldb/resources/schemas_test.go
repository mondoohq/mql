// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	mysqldriver "github.com/go-sql-driver/mysql"
	"go.mondoo.com/mql/llx"
)

// Measured: MySQL 8.4.13, INNODB_TABLES as an account without PROCESS.
var errProcessDenied = &mysqldriver.MySQLError{
	Number:  1227,
	Message: "Access denied; you need (at least one of) the PROCESS privilege(s) for this operation",
}

func TestTablespaceEncryptionOf(t *testing.T) {
	innodb := func(name, options string) tableRow {
		return tableRow{schema: "app", name: name, tableType: "BASE TABLE", engine: "InnoDB", createOptions: options}
	}
	// Measured: MySQL 8.0.15, where neither table names its encryption.
	general := tablespaceEncryption{general: map[string]bool{"app/gen_noclause": true, "app/gen_plain": false}}
	refused := tablespaceEncryption{refused: errProcessDenied}

	tests := []struct {
		name string
		enc  tablespaceEncryption
		row  tableRow
		want any
	}{
		// Measured: MySQL 8.4.13
		{"encrypted by its options", tablespaceEncryption{}, innodb("own_enc", "ENCRYPTION='Y'"), true},
		{"not encrypted", tablespaceEncryption{}, innodb("own_plain", ""), false},
		{"view", tablespaceEncryption{}, tableRow{schema: "app", name: "v", tableType: "VIEW"}, nil},
		{"information_schema table", tablespaceEncryption{}, tableRow{schema: "information_schema", name: "TABLES", tableType: "SYSTEM VIEW"}, nil},
		// Measured: MySQL 8.0.15
		{"encrypted general tablespace", general, innodb("gen_noclause", ""), true},
		{"plain general tablespace", general, innodb("gen_plain", ""), false},
		// Synthetic: the remaining combinations
		{"table outside general tablespaces", general, innodb("other", ""), false},
		{"name InnoDB may write differently", general, innodb("Größe", ""), nil},
		{"MariaDB tablespace", tablespaceEncryption{}, tableRow{tableType: "BASE TABLE", engine: "InnoDB", tablespaceEncrypted: true}, true},
		{"refused", refused, innodb("t", ""), nil},
		{"refused, but the options tell", refused, innodb("t", "`ENCRYPTED`='YES'"), true},
		{"refused, but not an InnoDB table", refused, tableRow{tableType: "BASE TABLE", engine: "MyISAM"}, false},
		{"refused view", refused, tableRow{tableType: "VIEW"}, nil},
	}
	setStructuredErrors(t, false)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.enc.of(tc.row)
			if got.Error != nil || got.Value != tc.want {
				t.Errorf("encrypted = %v (err=%v), want %v", got.Value, got.Error, tc.want)
			}
		})
	}
}

func TestTablespaceEncryptionRefusedIsForbidden(t *testing.T) {
	setStructuredErrors(t, true)
	refused := tablespaceEncryption{refused: errProcessDenied}
	got := refused.of(tableRow{schema: "app", name: "t", tableType: "BASE TABLE", engine: "InnoDB"})
	var e *llx.Error
	if !errors.Is(got.Error, llx.ErrForbidden) || !errors.As(got.Error, &e) {
		t.Fatalf("encrypted error = %v, want forbidden", got.Error)
	}
	if len(e.Permissions) != 1 || e.Permissions[0] != "PROCESS ON *.*" {
		t.Errorf("permissions = %v", e.Permissions)
	}
	if got := refused.of(tableRow{tableType: "VIEW"}); got.Error != nil || got.Value != nil {
		t.Errorf("view = %v (err=%v), want null", got.Value, got.Error)
	}
}

func TestOptionsOmitGeneralTablespaces(t *testing.T) {
	cases := map[string]bool{
		"8.0.13":        true,
		"8.0.15":        true,
		"8.0.13-3":      true, // Percona
		"8.0.12":        false,
		"8.0.16":        false,
		"8.0.46-37":     false,
		"8.4.13":        false,
		"5.7.44-48-log": false,
		"9.1.14":        false,
		"":              false,
	}
	for in, want := range cases {
		if got := optionsOmitGeneralTablespaces(in); got != want {
			t.Errorf("optionsOmitGeneralTablespaces(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestInnodbTableName(t *testing.T) {
	// Measured: MySQL 8.4.13, INNODB_TABLES.NAME
	cases := map[[2]string]string{
		{"app", "UPPER_T"}:       "app/UPPER_T",
		{"app", "odd-name $1.x"}: "app/odd@002dname@0020@00241@002ex",
		{"a-b", "t"}:             "a@002db/t",
	}
	for in, want := range cases {
		if got, ok := innodbTableName(in[0], in[1]); !ok || got != want {
			t.Errorf("innodbTableName(%q) = %q, %v, want %q", in, got, ok, want)
		}
	}
	// "Größe" is Gr@1i@1je there
	if got, ok := innodbTableName("app", "Größe"); ok {
		t.Errorf("innodbTableName(Größe) = %q, want not ok", got)
	}
}
