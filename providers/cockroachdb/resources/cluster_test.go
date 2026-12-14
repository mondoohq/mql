// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "testing"

func TestIsInsecureURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"postgresql://root@127.0.0.1:26257/defaultdb?sslmode=disable":                                                      true,
		"postgresql://root@127.0.0.1:26257/defaultdb?sslcert=%2Fcerts%2Fclient.root.crt&sslmode=verify-full&sslrootcert=x": false,
		"postgresql://root@127.0.0.1:26257/defaultdb":                                                                      false,
		"::not a url": false,
	} {
		if got := isInsecureURL(raw); got != want {
			t.Errorf("isInsecureURL(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestFormatClusterVersion(t *testing.T) {
	for raw, want := range map[string]string{
		`{"internal": 0, "major": 25, "minor": 4, "patch": 0}`:  "25.4",
		`{"internal": 12, "major": 25, "minor": 3, "patch": 0}`: "25.3-12",
	} {
		got, err := formatClusterVersion([]byte(raw))
		if err != nil || got != want {
			t.Errorf("formatClusterVersion(%s) = %q, %v; want %q", raw, got, err, want)
		}
	}
	if _, err := formatClusterVersion([]byte("not json")); err == nil {
		t.Error("formatClusterVersion(not json) did not fail")
	}
}

func TestSettingType(t *testing.T) {
	for code, want := range map[string]string{
		"b": "bool", "i": "int", "f": "float", "s": "string", "e": "enum",
		"d": "duration", "z": "byteSize", "m": "version", "p": "p",
	} {
		if got := settingType(code); got != want {
			t.Errorf("settingType(%q) = %q, want %q", code, got, want)
		}
	}
}

func TestParseSettingRow(t *testing.T) {
	// Measured: CockroachDB v24.3.20, 2026-12-10, to_jsonb of a
	// crdb_internal.cluster_settings row. 24.3 has no sensitive column.
	row, err := parseSettingRow([]byte(`{"default_value": "8", "description": "the size, in bytes, of an INT type", "key": "sql.defaults.default_int_size", "origin": "default", "public": true, "type": "i", "value": "8", "variable": "sql.defaults.default_int_size"}`))
	if err != nil {
		t.Fatal(err)
	}
	want := settingRow{Variable: "sql.defaults.default_int_size", Value: "8", DefaultValue: "8", Type: "i", Origin: "default", Public: true, Description: "the size, in bytes, of an INT type"}
	if row != want {
		t.Errorf("24.3 row = %+v, want %+v", row, want)
	}

	// Measured: CockroachDB v26.4.2, 2026-12-10, same query.
	row, err = parseSettingRow([]byte(`{"default_value": "", "description": "host-based authentication configuration to use during connection authentication", "key": "server.host_based_authentication.configuration", "origin": "default", "public": true, "reportable": false, "sensitive": true, "type": "s", "value": "", "variable": "server.host_based_authentication.configuration"}`))
	if err != nil {
		t.Fatal(err)
	}
	if row.Sensitive == nil || !*row.Sensitive {
		t.Errorf("26.4 sensitive = %v, want true", row.Sensitive)
	}
	if row.Variable != "server.host_based_authentication.configuration" || row.Type != "s" || !row.Public {
		t.Errorf("26.4 row = %+v", row)
	}

	// Synthetic: malformed input; no target showed this.
	if _, err := parseSettingRow([]byte(`{`)); err == nil {
		t.Error("malformed row did not fail")
	}
}
