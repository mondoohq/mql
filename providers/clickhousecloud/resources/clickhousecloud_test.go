// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/clickhousecloud/connection"
)

// newFakeRuntime connects a runtime to an httptest server that answers each
// organization-relative path from routes with the given body. A route whose body
// is a number answers with that HTTP status.
func newFakeRuntime(t *testing.T, routes map[string]string) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if q := r.URL.RawQuery; q != "" {
			path += "?" + q
		}
		body, ok := routes[path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if code, err := strconv.Atoi(body); err == nil {
			w.WriteHeader(code)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Type:        "clickhousecloud",
		Options:     map[string]string{"organization-id": "org1", "api-url": srv.URL},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("k", "s")},
	}
	conn, err := connection.NewClickhousecloudConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	if err != nil {
		t.Fatalf("connection: %v", err)
	}
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

func TestRefusal(t *testing.T) {
	// Synthetic: errors shaped as the connection builds them.
	status := func(code int) error {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		defer srv.Close()
		conf := &inventory.Config{
			Options:     map[string]string{"organization-id": "org1", "api-url": srv.URL},
			Credentials: []*vault.Credential{vault.NewPasswordCredential("k", "s")},
		}
		conn, err := connection.NewClickhousecloudConnection(1, &inventory.Asset{}, conf)
		if err != nil {
			t.Fatalf("connection: %v", err)
		}
		var out []any
		return conn.Get(conn.Context(), "/x", &out)
	}

	if err := refusal(status(http.StatusUnauthorized)); !errors.Is(err, llx.ErrUnauthenticated) {
		t.Errorf("401: kind = %v, want unauthenticated (%v)", llx.KindOf(err), err)
	}
	if err := refusal(status(http.StatusForbidden)); !errors.Is(err, llx.ErrForbidden) {
		t.Errorf("403: kind = %v, want forbidden (%v)", llx.KindOf(err), err)
	}
	transport := fmt.Errorf("dial tcp: connection refused")
	if err := refusal(transport); err != transport {
		t.Errorf("transport error changed to %v", err)
	}
	if err := refusal(nil); err != nil {
		t.Errorf("refusal(nil) = %v", err)
	}
}
