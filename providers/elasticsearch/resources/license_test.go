// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/elasticsearch/connection"
)

func licenseTestCluster(t *testing.T, status int, body string) *mqlElasticsearchCluster {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Elastic-Product", "Elasticsearch")
		if r.URL.Path != "/_license" {
			t.Errorf("unexpected request %s", r.URL.Path)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	host, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conf := &inventory.Config{
		Type:    "elasticsearch",
		Options: map[string]string{"host": host, "port": port, "scheme": "http"},
	}
	conn, err := connection.NewElasticsearchConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	if err != nil {
		t.Fatal(err)
	}
	return &mqlElasticsearchCluster{MqlRuntime: plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)}
}

// Synthetic: answers of GET /_license in the shape its source writes.
func TestLicense(t *testing.T) {
	setStructuredErrors(t, false)
	c := licenseTestCluster(t, http.StatusOK, `{"license": {"status": "expired", "uid": "x", "type": "gold", "issued_to": "Example"}}`)
	typ, err := c.licenseType()
	if err != nil || typ != "gold" {
		t.Errorf("licenseType = %q, %v", typ, err)
	}
	status, err := c.licenseStatus()
	if err != nil || status != "expired" {
		t.Errorf("licenseStatus = %q, %v", status, err)
	}

	c = licenseTestCluster(t, http.StatusNotFound, `{}`)
	if _, err := c.licenseType(); err != nil || !c.LicenseType.IsNull() {
		t.Errorf("no license: null %v, %v", c.LicenseType.IsNull(), err)
	}

	c = licenseTestCluster(t, http.StatusForbidden, `{}`)
	if _, err := c.licenseStatus(); err != nil || !c.LicenseStatus.IsNull() {
		t.Errorf("refused: null %v, %v", c.LicenseStatus.IsNull(), err)
	}

	setStructuredErrors(t, true)
	c = licenseTestCluster(t, http.StatusForbidden, `{}`)
	if _, err := c.licenseType(); !errors.Is(err, llx.ErrForbidden) {
		t.Errorf("refused with structured errors = %v, want forbidden", err)
	}
}

// Synthetic: the security part of GET /_xpack/usage. With the security
// features off the cluster leaves everything but available and enabled out.
func TestSecurityArgs(t *testing.T) {
	decode := func(body string) esUsage {
		var u esUsage
		if err := json.Unmarshal([]byte(body), &u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	off := securityArgs(decode(`{"security": {"available": true, "enabled": false}}`))
	if off["enabled"].Value != false || off["anonymousAccessEnabled"].Value != nil {
		t.Errorf("security off: enabled %v, anonymous %v; want false and null", off["enabled"].Value, off["anonymousAccessEnabled"].Value)
	}
	on := securityArgs(decode(`{"security": {"available": true, "enabled": true, "anonymous": {"enabled": false}, "audit": {"enabled": true}, "ssl": {"http": {"enabled": true}}}}`))
	if on["anonymousAccessEnabled"].Value != false || on["auditLoggingEnabled"].Value != true || on["httpTlsEnabled"].Value != true {
		t.Errorf("security on: %v", on)
	}
	open := securityArgs(decode(`{"security": {"enabled": true, "anonymous": {"enabled": true}}}`))
	if open["anonymousAccessEnabled"].Value != true {
		t.Errorf("anonymous on = %v", open["anonymousAccessEnabled"].Value)
	}
}
