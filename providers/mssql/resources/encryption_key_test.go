// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"database/sql"
	"testing"
	"time"
)

func TestEncryptionStateDesc(t *testing.T) {
	cases := []struct {
		state int64
		want  string
	}{
		// Measured: SQL Server 2022 RTM-CU28-GDR (16.0.4335.5) on Linux
		// (Docker), 2026-12-10: encryption_state 3 with encryption_state_desc
		// ENCRYPTED for a database with TDE on, and for tempdb.
		{3, "ENCRYPTED"},
		// Synthetic: the remaining states from the documented
		// encryption_state values; no target showed them.
		{0, "NONE"},
		{1, "UNENCRYPTED"},
		{2, "ENCRYPTION_IN_PROGRESS"},
		{4, "KEY_CHANGE_IN_PROGRESS"},
		{5, "DECRYPTION_IN_PROGRESS"},
		{6, "PROTECTION_CHANGE_IN_PROGRESS"},
		// Synthetic: a state a later release might add reads as unknown.
		{7, ""},
		{-1, ""},
	}
	for _, tc := range cases {
		if got := encryptionStateDesc(tc.state); got != tc.want {
			t.Errorf("encryptionStateDesc(%d) = %q, want %q", tc.state, got, tc.want)
		}
	}
}

func TestDmvTime(t *testing.T) {
	// Measured: same target and date; tempdb's key reports set_date
	// 1900-01-01 00:00:00.000, and a user database's key the time TDE was
	// turned on.
	never := time.Date(1900, 1, 1, 0, 0, 0, 0, time.UTC)
	if got := dmvTime(sql.NullTime{Time: never, Valid: true}); got != nil {
		t.Errorf("dmvTime(1900-01-01) = %v, want nil", got)
	}
	set := time.Date(2026, 12, 10, 22, 15, 22, 160_000_000, time.UTC)
	got := dmvTime(sql.NullTime{Time: set, Valid: true})
	if got == nil || !got.Equal(set) {
		t.Errorf("dmvTime(%v) = %v, want the same time", set, got)
	}
	// Synthetic: a NULL column; no target showed this.
	if got := dmvTime(sql.NullTime{}); got != nil {
		t.Errorf("dmvTime(NULL) = %v, want nil", got)
	}
}
