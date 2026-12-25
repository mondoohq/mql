// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestDatasourceTLSClientAuth(t *testing.T) {
	tests := []struct {
		name         string
		jsonData     map[string]any
		secureFields []any
		want         bool
	}{
		{"nothing configured", nil, nil, false},
		{"tlsAuth bool", map[string]any{"tlsAuth": true}, nil, true},
		{"tlsAuth string", map[string]any{"tlsAuth": "true"}, nil, true},
		{"tlsAuth false", map[string]any{"tlsAuth": false}, nil, false},
		{"tlsClientCert secret present", nil, []any{"tlsClientCert"}, true},
		{"tlsClientKey secret present", nil, []any{"httpHeaderValue1", "tlsClientKey"}, true},
		{"unrelated secret only", nil, []any{"basicAuthPassword"}, false},
		// A non-string element in secureFields must not panic.
		{"non-string secure field", nil, []any{42, "tlsClientCert"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, datasourceTLSClientAuth(tt.jsonData, tt.secureFields))
		})
	}
}

func TestDatasourceDetailFields(t *testing.T) {
	// Measured: grafana/grafana 13.4.0 (Docker), 2026-12-21, one Loki
	// datasource in both responses, logo and type name cut. The list has none
	// of basicAuthUser, withCredentials and secureJsonFields.
	const (
		list   = `[{"id":2,"uid":"eg804x7gg6rcwa","orgId":1,"name":"secure-ds","type":"loki","access":"proxy","url":"https://loki:3100","user":"","database":"","basicAuth":true,"isDefault":false,"jsonData":{"tlsAuth":false},"readOnly":false}]`
		detail = `{"id":2,"uid":"eg804x7gg6rcwa","orgId":1,"name":"secure-ds","type":"loki","access":"proxy","url":"https://loki:3100","user":"","database":"","basicAuth":true,"basicAuthUser":"svc","withCredentials":true,"isDefault":false,"jsonData":{"tlsAuth":false},"secureJsonFields":{"basicAuthPassword":true,"tlsClientCert":true},"version":1,"readOnly":false,"apiVersion":""}`
	)
	read := func(t *testing.T, status int, body string) (*mqlGrafanaDatasource, *int) {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/datasources" {
				_, _ = w.Write([]byte(list))
				return
			}
			assert.Equal(t, "/api/datasources/uid/eg804x7gg6rcwa", r.URL.Path)
			calls++
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		sources, err := (&mqlGrafana{MqlRuntime: newTestRuntime(t, srv.URL)}).datasources()
		require.NoError(t, err)
		require.Len(t, sources, 1)
		return sources[0].(*mqlGrafanaDatasource), &calls
	}

	t.Run("read from the detail endpoint with one request", func(t *testing.T) {
		ds, calls := read(t, http.StatusOK, detail)
		assert.Equal(t, 0, *calls, "listing must not fetch details")
		assert.Equal(t, "svc", ds.GetBasicAuthUser().Data)
		assert.True(t, ds.GetWithCredentials().Data)
		assert.Equal(t, []any{"basicAuthPassword", "tlsClientCert"}, ds.GetSecureJsonFields().Data)
		assert.True(t, ds.GetTlsClientAuth().Data)
		assert.False(t, ds.GetHasPassword().Data)
		assert.False(t, ds.GetHasBasicAuthPassword().Data)
		assert.Equal(t, 1, *calls)
	})
	t.Run("refusal is an error, not false", func(t *testing.T) {
		// Synthetic: a credential that may list but not read the datasource.
		ds, _ := read(t, http.StatusForbidden, `{"message":"Access denied"}`)
		assertForbidden(t, ds.GetWithCredentials().Error, "datasources:read")
		assertForbidden(t, ds.GetTlsClientAuth().Error, "datasources:read")
	})
	t.Run("deleted since the list", func(t *testing.T) {
		// Synthetic: no target showed this.
		ds, _ := read(t, http.StatusNotFound, `{"message":"Data source not found"}`)
		assert.ErrorIs(t, ds.GetSecureJsonFields().Error, llx.ErrNotFound)
	})
}
