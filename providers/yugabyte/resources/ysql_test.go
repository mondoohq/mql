// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "testing"

// Synthetic: pg_hba_file_rules.options entries are name=value.
func TestParseHBAOptions(t *testing.T) {
	got := parseHBAOptions([]string{"clientcert=verify-full", "map=users", "flag", "ldapurl=ldap://h/x?a=b"})
	want := map[string]string{"clientcert": "verify-full", "map": "users", "flag": "", "ldapurl": "ldap://h/x?a=b"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %v, want %q", k, got[k], v)
		}
	}
	if len(parseHBAOptions(nil)) != 0 {
		t.Error("no options parsed to entries")
	}
}

// Synthetic: pg_hba_file_rules rows with a NULL line_number (COALESCE maps it to
// 0 for file/global parse errors) must not collide on a shared __id.
func TestHbaArgsID(t *testing.T) {
	id := func(row hbaRow, ordinal int) string {
		return hbaArgs(row, ordinal)["__id"].Value.(string)
	}
	if got := id(hbaRow{lineNumber: 5}, 0); got != "yugabyte.ysql.hbaRule/5" {
		t.Errorf("numbered rule __id = %q, want .../5", got)
	}
	a := id(hbaRow{lineNumber: 0}, 0)
	b := id(hbaRow{lineNumber: 0}, 1)
	if a == b {
		t.Errorf("two null-line rules share __id %q", a)
	}
	if a != "yugabyte.ysql.hbaRule/error-0" || b != "yugabyte.ysql.hbaRule/error-1" {
		t.Errorf("null-line __ids = %q, %q", a, b)
	}
}
