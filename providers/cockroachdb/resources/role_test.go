// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"reflect"
	"testing"
)

func TestParseSessionSettings(t *testing.T) {
	got := parseSessionSettings([]string{"idle_in_session_timeout=15m", "search_path=public,app", "broken"})
	want := map[string]string{"idle_in_session_timeout": "15m", "search_path": "public,app"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseSessionSettings = %v, want %v", got, want)
	}
}

func TestParseRoleOptions(t *testing.T) {
	for name, tc := range map[string]struct {
		in   any
		want []string
	}{
		// Measured: CockroachDB v24.3.20, 2026-12-10, SHOW USERS returns
		// options as one STRING.
		"24.3 several": {"CONTROLJOB, CREATEDB, CREATELOGIN, VALID UNTIL=2030-01-01 00:00:00+00", []string{"CONTROLJOB", "CREATEDB", "CREATELOGIN", "VALID UNTIL=2030-01-01 00:00:00+00"}},
		"24.3 one":     {"NOLOGIN", []string{"NOLOGIN"}},
		"24.3 none":    {"", []string{}},
		// Measured: CockroachDB v26.4.2 and v25.4.3, 2026-12-10, a STRING[]
		// that pgx decodes into []any.
		"26.4 several": {[]any{"CONTROLJOB", "CREATEDB", "CREATELOGIN", "VALID UNTIL=2030-01-01 00:00:00+00"}, []string{"CONTROLJOB", "CREATEDB", "CREATELOGIN", "VALID UNTIL=2030-01-01 00:00:00+00"}},
		"26.4 none":    {[]any{}, []string{}},
		// Synthetic: NULL column; no target showed this.
		"null": {nil, []string{}},
	} {
		if got := parseRoleOptions(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: parseRoleOptions(%#v) = %#v, want %#v", name, tc.in, got, tc.want)
		}
	}
}
