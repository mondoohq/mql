// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"go.mondoo.com/mql/providers/yugabyte/connection"
)

// Synthetic: pg_hba_file_rules.options entries are name=value.
func TestParseHBAOptions(t *testing.T) {
	got := parseHBAOptions([]string{"clientcert=verify-full", "map=users", "flag", "ldapsearchfilter=(uid=$username)", "ldapbindpasswd=hunter2=x", "newoption=secret", "ldapserver=ldap.example.com"})
	want := map[string]string{"clientcert": "verify-full", "map": "users", "flag": "", "ldapsearchfilter": "(uid=$username)", "ldapbindpasswd": "***", "newoption": "***", "ldapserver": "ldap.example.com"}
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

// The messages are those of PostgreSQL's hba.c; the quoted text is synthetic.
func TestRedactHBAError(t *testing.T) {
	for msg, want := range map[string]string{
		"":                                  "",
		`invalid connection type "hunter2"`: `invalid connection type "***"`,
		`unrecognized authentication option name: "hunter2"`:      `unrecognized authentication option name: "***"`,
		`could not parse LDAP URL "ldap://a:hunter2@h": Bad URL`:  `could not parse LDAP URL "***": Bad URL`,
		`invalid IP address "hunter"2": Name does not resolve`:    `invalid IP address "***": Name does not resolve`,
		"authentication option not in name=value format: hunter2": "authentication option not in name=value format: ***",
		"end-of-line before authentication method":                "end-of-line before authentication method",
	} {
		if got := redactHBAError(msg); got != want {
			t.Errorf("redactHBAError(%q) = %q, want %q", msg, got, want)
		}
	}
	if got := hbaArgs(hbaRow{err: `invalid connection type "hunter2"`}, 0)["error"].Value.(string); strings.Contains(got, "hunter2") {
		t.Errorf("error = %q leaks the rule", got)
	}
}

// Synthetic: the flag shapes of /api/v1/varz. The server masks the value of
// ysql_hba_conf_csv whether or not it is set, so only the type tells.
func TestAnyHasCustomHBARules(t *testing.T) {
	flags := func(typ string) []connection.Flag {
		return []connection.Flag{
			{Name: "ysql_enable_auth", Value: "false", Type: "Default"},
			{Name: "ysql_hba_conf_csv", Value: "***", Type: typ},
			{Name: "ysql_hba_conf", Value: "***", Type: "Default"},
		}
	}
	for _, tc := range []struct {
		name    string
		servers [][]connection.Flag
		want    bool
	}{
		{"none set", [][]connection.Flag{flags("Default"), flags("Default")}, false},
		{"one set", [][]connection.Flag{flags("Default"), flags("Custom")}, true},
		{"deprecated flag set", [][]connection.Flag{{{Name: "ysql_hba_conf_csv", Type: "Default"}, {Name: "ysql_hba_conf", Type: "Custom"}}}, true},
	} {
		got, err := anyHasCustomHBARules(tc.servers)
		if err != nil || got != tc.want {
			t.Errorf("%s: got %v, %v, want %v", tc.name, got, err, tc.want)
		}
	}
	if _, err := anyHasCustomHBARules(nil); err == nil {
		t.Error("no tablet servers answered")
	}
	if _, err := anyHasCustomHBARules([][]connection.Flag{{{Name: "ysql_enable_auth"}}}); err == nil {
		t.Error("a server without the flag answered")
	}
}

func TestFlagValueMasksHBARules(t *testing.T) {
	rules := `host all all 0.0.0.0/0 ldap ldapserver=ldap.example.com ldapbindpasswd=hunter2`
	if got := flagValue(connection.Flag{Name: "ysql_hba_conf_csv", Value: rules}); got != "***" {
		t.Errorf("rules = %q", got)
	}
	if got := flagValue(connection.Flag{Name: "ysql_hba_conf_csv"}); got != "" {
		t.Errorf("unset rules = %q, want empty", got)
	}
	if got := flagValue(connection.Flag{Name: "ysql_enable_auth", Value: "true"}); got != "true" {
		t.Errorf("another flag = %q", got)
	}
}

func TestParseHBAOptionsRedactsSwallowedPassword(t *testing.T) {
	got := parseHBAOptions([]string{"ldapserver=x,ldapbindpasswd=hunter2", "ldapport=389"})
	if got["ldapserver"] != redacted || got["ldapport"] != "389" {
		t.Errorf("options = %v, want ldapserver redacted and ldapport 389", got)
	}
}
