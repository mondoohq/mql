// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgtype"
	"go.mondoo.com/mql/llx"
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
		// Synthetic: a driver that decodes STRING[] into []string; no target showed this.
		"[]string": {[]string{"NOLOGIN"}, []string{"NOLOGIN"}},
	} {
		got, err := parseRoleOptions(tc.in)
		if err != nil {
			t.Errorf("%s: parseRoleOptions(%#v) error: %v", name, tc.in, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: parseRoleOptions(%#v) = %#v, want %#v", name, tc.in, got, tc.want)
		}
	}
}

func TestParseRoleOptionsRejectsUnknownShapes(t *testing.T) {
	// Synthetic: shapes no target showed; each must fail as malformed data
	// instead of reading as "no options".
	for name, in := range map[string]any{
		"unknown type":       int64(7),
		"non-string element": []any{"CREATEDB", int64(1)},
	} {
		got, err := parseRoleOptions(in)
		if err == nil {
			t.Errorf("%s: parseRoleOptions(%#v) = %#v, want error", name, in, got)
			continue
		}
		if !errors.Is(err, llx.ErrMalformedData) {
			t.Errorf("%s: error %v is not MalformedData", name, err)
		}
	}
}

func TestRoleValidUntil(t *testing.T) {
	// Measured: CockroachDB v26.4.3, 2026-12-22, VALID UNTIL with a time in
	// another zone, 'infinity', '-infinity', and no option.
	june := time.Date(2020, 6, 1, 3, 0, 0, 0, time.UTC)
	never := llx.NeverPastTime
	for name, tc := range map[string]struct {
		in   pgtype.Timestamptz
		want *time.Time
	}{
		"time":      {pgtype.Timestamptz{Time: june.In(time.FixedZone("", 9*3600)), Valid: true}, &june},
		"infinity":  {pgtype.Timestamptz{InfinityModifier: pgtype.Infinity, Valid: true}, nil},
		"-infinity": {pgtype.Timestamptz{InfinityModifier: pgtype.NegativeInfinity, Valid: true}, &never},
		"unset":     {pgtype.Timestamptz{}, nil},
	} {
		if got := roleValidUntil(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: roleValidUntil = %v, want %v", name, got, tc.want)
		}
	}
}

func TestEffectiveDefaults(t *testing.T) {
	// Measured: CockroachDB v26.4.3, 2026-12-22. After ALTER ROLE ALL SET
	// statement_timeout, a session of root shows 0 and one of a user 60000.
	defaults := map[string]map[string]string{
		allRoles: {"statement_timeout": "60s"},
		"carol":  {"idle_in_session_timeout": "300s"},
		// Synthetic: a role overriding the default for all; no target showed this.
		"dave": {"statement_timeout": "5s"},
	}
	for role, want := range map[string]map[string]string{
		"root":    {},
		"node":    {},
		"auditor": {"statement_timeout": "60s"},
		"carol":   {"statement_timeout": "60s", "idle_in_session_timeout": "300s"},
		"dave":    {"statement_timeout": "5s"},
	} {
		if got := effectiveDefaults(defaults, role); !reflect.DeepEqual(got, want) {
			t.Errorf("effectiveDefaults(%s) = %v, want %v", role, got, want)
		}
	}
}
