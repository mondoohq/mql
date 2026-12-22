// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	mssqldb "github.com/microsoft/go-mssqldb"
	"go.mondoo.com/mql/llx"
)

func TestBackupKeyAlgorithm(t *testing.T) {
	cases := map[string]string{
		// Documented: NO_Encryption is what msdb.dbo.backupset records for a
		// backup that is not encrypted.
		"NO_Encryption": "",
		// Synthetic: NULL read as an empty string.
		"":                "",
		"aes_256":         "aes_256",
		"AES_128":         "AES_128",
		"triple_des_3key": "triple_des_3key",
	}
	for in, want := range cases {
		if got := backupKeyAlgorithm(in); got != want {
			t.Errorf("backupKeyAlgorithm(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestBackupTimesError(t *testing.T) {
	// Measured: SQL Server 2022 RTM-CU28-GDR on Linux (Docker), 2026-12-22,
	// a login denied SELECT on the table.
	denied := mssqldb.Error{Number: 229, Class: 14, State: 5,
		Message: "The SELECT permission was denied on the object 'backupset', database 'msdb', schema 'dbo'."}
	// Neither way of not reading the history is an answer, with or without
	// structured errors: a null would say that no backup is recorded.
	for _, on := range []bool{false, true} {
		setStructuredErrors(t, on)
		err := backupTimesError(denied)
		var e *llx.Error
		if !errors.Is(err, llx.ErrForbidden) || !errors.As(err, &e) || len(e.Permissions) != 1 || e.Permissions[0] != "SELECT ON msdb.dbo.backupset" {
			t.Errorf("StructuredErrors=%v: denied = %v, want forbidden naming the table", on, err)
		}
		if err := backupTimesError(errNoMsdb); llx.KindOf(err) != llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE {
			t.Errorf("StructuredErrors=%v: no msdb = %v, want not applicable", on, err)
		}
	}
	other := errors.New("driver: bad connection")
	if err := backupTimesError(other); err != other {
		t.Errorf("other error = %v, want it unchanged", err)
	}
}
