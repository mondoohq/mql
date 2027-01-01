// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"net"
	"strconv"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"go.mondoo.com/mql/llx"
)

// Synthetic: SQLSTATE codes a cluster answers with; no target showed this.
func TestClassify(t *testing.T) {
	for code, want := range map[string]llx.ErrorKind{
		"42501": llx.ErrorKind_ERROR_KIND_FORBIDDEN,
		"28P01": llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED,
		"28000": llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED,
		"57P03": llx.ErrorKind_ERROR_KIND_UNAVAILABLE,
		"42P01": llx.ErrorKind_ERROR_KIND_UNSPECIFIED,
	} {
		if got := llx.KindOf(Classify(fmt.Errorf("query: %w", &pgconn.PgError{Code: code}))); got != want {
			t.Errorf("Classify(%s) kind = %s, want %s", code, got, want)
		}
	}
	if err := Classify(nil); err != nil {
		t.Errorf("Classify(nil) = %v", err)
	}
	timeout := errors.New("i/o timeout")
	if got := Classify(timeout); got != timeout {
		t.Errorf("Classify(%v) = %v, want it unchanged", timeout, got)
	}

	var lerr *llx.Error
	if !errors.As(Classify(&pgconn.PgError{Code: "42501"}, "VIEWJOB"), &lerr) || len(lerr.Permissions) != 1 || lerr.Permissions[0] != "VIEWJOB" {
		t.Errorf("permissions = %+v, want [VIEWJOB]", lerr)
	}
}

// The driver's own error for a port nothing listens on, as Connect reports it.
func TestClusterConnectionRefused(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()

	conn := newTestConn(t, map[string]string{OptionPort: strconv.Itoa(port)}, "")
	conn.host = "127.0.0.1"
	defer conn.Close()
	if _, err := conn.Cluster(); llx.KindOf(err) != llx.ErrorKind_ERROR_KIND_UNAVAILABLE {
		t.Errorf("Cluster() error = %v, want Unavailable", err)
	}
}
