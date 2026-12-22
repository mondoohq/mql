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
