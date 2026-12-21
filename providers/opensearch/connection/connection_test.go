// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"testing"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func newTestConn(t *testing.T, opts map[string]string) *OpensearchConnection {
	t.Helper()
	if opts == nil {
		opts = map[string]string{}
	}
	if opts[OptionHost] == "" {
		opts[OptionHost] = "os.example.com"
	}
	conf := &inventory.Config{Type: "opensearch", Options: opts}
	asset := &inventory.Asset{Connections: []*inventory.Config{conf}}
	conn, err := NewOpensearchConnection(1, asset, conf)
	if err != nil {
		t.Fatalf("NewOpensearchConnection: %v", err)
	}
	return conn
}

func TestAddressDefaults(t *testing.T) {
	// Default scheme https and port 9200.
	if got := newTestConn(t, nil).address(); got != "https://os.example.com:9200" {
		t.Errorf("address = %q", got)
	}
	c := newTestConn(t, map[string]string{OptionScheme: "http", OptionPort: "9201"})
	if got := c.address(); got != "http://os.example.com:9201" {
		t.Errorf("address = %q", got)
	}
}

func TestServerID(t *testing.T) {
	if got := newTestConn(t, map[string]string{OptionPort: "9250"}).ServerID(); got != "os.example.com:9250" {
		t.Errorf("ServerID = %q", got)
	}
}

func TestPermissionError(t *testing.T) {
	err := &PermissionError{Path: "/_plugins/_security/api/roles", StatusCode: 403}
	if !IsPermissionError(err) {
		t.Error("PermissionError should be classified as a permission error")
	}
	if IsPermissionError(errors.New("boom")) {
		t.Error("a plain error is not a permission error")
	}
	if IsPermissionError(nil) {
		t.Error("nil is not a permission error")
	}
}

func TestIsNoHandler(t *testing.T) {
	// Measured: opensearchproject/opensearch 3.10.1 with
	// plugins.security.disabled=true, GET /_plugins/_security/health, 2026-12-21.
	noHandler := &StatusError{Path: "/_plugins/_security/health", StatusCode: 400,
		Body: `{"error":"no handler found for uri [/_plugins/_security/health] and method [GET]"}`}
	if !IsNoHandler(noHandler) {
		t.Error("a 400 no-handler answer should be classified as no handler")
	}
	if !IsNoHandler(fmt.Errorf("wrapped: %w", noHandler)) {
		t.Error("a wrapped no-handler answer should be classified as no handler")
	}

	// Synthetic: other answers that must not read as a missing plugin.
	for _, err := range []error{
		&StatusError{Path: "/x", StatusCode: 400, Body: `{"error":"illegal_argument_exception"}`},
		&StatusError{Path: "/x", StatusCode: 503, Body: `{"error":"no handler found for uri [/x] and method [GET]"}`},
		&PermissionError{Path: "/x", StatusCode: 403},
		errors.New("no handler found for uri"),
		nil,
	} {
		if IsNoHandler(err) {
			t.Errorf("IsNoHandler(%v) = true, want false", err)
		}
	}
}
