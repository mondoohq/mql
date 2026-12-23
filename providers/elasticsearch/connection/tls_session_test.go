// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestTLSVersion(t *testing.T) {
	// A refused request still shows the version of the connection.
	refuse := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	version := func(srv *httptest.Server, scheme string) string {
		t.Helper()
		host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn := newTestConn(t, map[string]string{"host": host, "port": port, "scheme": scheme, "tls-insecure": "true"})
		v, err := conn.TLSVersion()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	old := httptest.NewUnstartedServer(refuse)
	old.TLS = &tls.Config{MaxVersion: tls.VersionTLS12}
	old.StartTLS()
	defer old.Close()
	if v := version(old, "https"); v != "TLS 1.2" {
		t.Errorf("TLS 1.2 server = %q", v)
	}

	plain := httptest.NewServer(refuse)
	defer plain.Close()
	if v := version(plain, "http"); v != "" {
		t.Errorf("plain HTTP = %q, want none", v)
	}
}
