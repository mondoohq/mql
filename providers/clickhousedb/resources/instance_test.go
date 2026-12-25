// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/ClickHouse/clickhouse-go/v2/lib/proto"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Rows below are the system.grants rows ClickHouse 26.9 holds for a user after
//
//	GRANT SELECT ON db5.* TO grantor WITH GRANT OPTION;
//	REVOKE GRANT OPTION FOR SELECT ON db5.t FROM grantor;
//
// for which SHOW GRANTS prints the two statements back.
func TestRenderGrant(t *testing.T) {
	cases := []struct {
		accessType, scope string
		partial, option   bool
		want              string
	}{
		{"SELECT", "db5.*", false, true, "SELECT ON db5.* WITH GRANT OPTION"},
		{"SELECT", "db5.t", true, true, "REVOKE GRANT OPTION FOR SELECT ON db5.t"},
		{"SELECT", "db5.t", true, false, "REVOKE SELECT ON db5.t"},
		{"ALL", "*.*", false, false, "ALL ON *.*"},
	}
	for _, c := range cases {
		if got := renderGrant(c.accessType, c.scope, c.partial, c.option); got != c.want {
			t.Errorf("renderGrant(%s, %s, partial=%v, option=%v) = %q, want %q",
				c.accessType, c.scope, c.partial, c.option, got, c.want)
		}
	}
}

// Measured: system.grants rows of ClickHouse 26.12.3.7, 2026-12-23, read with
// the clickhouse client; want is what SHOW GRANTS prints for the same grant,
// except that SHOW GRANTS quotes names.
func TestGrantFromRow(t *testing.T) {
	columns := []string{
		"user_name", "role_name", "access_type", "access_object", "database", "table", "column",
		"is_partial_revoke", "grant_option", "is_wildcard", "is_obsolete",
	}
	s := func(v string) *string { return &v }
	var null *string
	role := s("r3")
	no, yes := uint8(0), uint8(1)
	for _, c := range []struct {
		want   string
		values []any
	}{
		{"ALTER USER ON u_np", []any{null, role, "ALTER USER", "u_np", null, null, null, no, no, no, no}},
		{"TABLE ENGINE ON S3", []any{null, role, "TABLE ENGINE", "S3", null, null, null, no, no, no, no}},
		{"SELECT ON app*.*", []any{null, role, "SELECT", "", s("app"), null, null, no, no, yes, no}},
		{"INSERT ON app.t*", []any{null, role, "INSERT", "", s("app"), s("t"), null, no, no, yes, no}},
		{"REVOKE SELECT ON app.sec*", []any{null, role, "SELECT", "", s("app"), s("sec"), null, yes, no, yes, no}},
		{"SELECT ON app.t(a)", []any{null, role, "SELECT", "", s("app"), s("t"), s("a"), no, no, no, no}},
		{"SELECT ON *.*", []any{null, role, "SELECT", "", null, null, null, no, no, no, no}},
	} {
		g, err := grantFromRow(columns, c.values)
		if err != nil {
			t.Errorf("%s: %v", c.want, err)
			continue
		}
		if got := renderGrant(g.accessType, g.scope(), g.partialRevoke, g.grantOption); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}

	// Synthetic: a release without access_object and is_wildcard.
	g, err := grantFromRow(
		[]string{"access_type", "database", "table", "column", "is_partial_revoke", "grant_option"},
		[]any{"SELECT", s("app"), null, null, no, yes})
	if err != nil {
		t.Fatal(err)
	}
	if got := g.scope(); got != "app.*" || !g.grantOption {
		t.Errorf("older release: scope %q, grant option %v; want app.*, true", got, g.grantOption)
	}
}

func TestFailedPort(t *testing.T) {
	// Synthetic: the refusal of a getServerPort call.
	denied := &proto.Exception{Code: 497, Name: "DB::Exception", Message: "Not enough privileges"}
	off := errors.New("code: 701, message: There is no port named tcp_port_secure")

	setStructuredErrors(t, false)
	if port, known, err := failedPort("tcp_port_secure", off); port != 0 || !known || err != nil {
		t.Errorf("listener off = %d, %v, %v; want a known 0", port, known, err)
	}
	if _, known, err := failedPort("tcp_port", denied); known || err != nil {
		t.Errorf("refused = known %v, %v; want unknown without an error", known, err)
	}
	if _, _, err := failedPort("tcp_port", errors.New("i/o timeout")); err == nil {
		t.Error("a transport error was dropped")
	}

	setStructuredErrors(t, true)
	if _, _, err := failedPort("tcp_port", denied); !errors.Is(err, llx.ErrForbidden) {
		t.Errorf("refused with structured errors = %v, want forbidden", err)
	}
}

func TestTLSEnabledUnknownPorts(t *testing.T) {
	port := func(p int64) plugin.TValue[int64] { return plugin.TValue[int64]{Data: p, State: plugin.StateIsSet} }
	null := plugin.TValue[int64]{State: plugin.StateIsSet | plugin.StateIsNull}
	for _, tc := range []struct {
		name          string
		native, https plugin.TValue[int64]
		want, isNull  bool
	}{
		{"both off", port(0), port(0), false, false},
		{"one on", port(0), port(8443), true, false},
		{"one on, one unknown", null, port(8443), true, false},
		{"one off, one unknown", port(0), null, false, true},
		{"both unknown", null, null, false, true},
	} {
		r := &mqlClickhousedbInstance{TcpPortSecure: tc.native, HttpsPort: tc.https}
		got, err := r.tlsEnabled()
		if err != nil || got != tc.want || r.TlsEnabled.IsNull() != tc.isNull {
			t.Errorf("%s: got %v, null %v, %v", tc.name, got, r.TlsEnabled.IsNull(), err)
		}
	}
}
