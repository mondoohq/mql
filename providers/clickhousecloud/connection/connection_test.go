// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func newTestConn(t *testing.T, apiURL, org, key, secret string) (*ClickhousecloudConnection, error) {
	t.Helper()
	opts := map[string]string{}
	if org != "" {
		opts[OptionOrg] = org
	}
	if apiURL != "" {
		opts[OptionAPIURL] = apiURL
	}
	conf := &inventory.Config{
		Type:        "clickhousecloud",
		Options:     opts,
		Credentials: []*vault.Credential{vault.NewPasswordCredential(key, secret)},
	}
	asset := &inventory.Asset{Connections: []*inventory.Config{conf}}
	return NewClickhousecloudConnection(1, asset, conf)
}

func TestConnectionValidation(t *testing.T) {
	if _, err := newTestConn(t, "", "", "k", "s"); err == nil {
		t.Error("expected error when organization-id is missing")
	}
	if _, err := newTestConn(t, "", "org1", "", ""); err == nil {
		t.Error("expected error when API key is missing")
	}
	c, err := newTestConn(t, "", "org1", "k", "s")
	if err != nil {
		t.Fatalf("valid connection errored: %v", err)
	}
	if c.ServerID() != "org1" || c.OrgID() != "org1" {
		t.Errorf("ServerID/OrgID = %q/%q", c.ServerID(), c.OrgID())
	}
}

func TestGetUnwrapsEnvelopeWithBasicAuth(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "keyid" || p != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/organizations/org1/services":
			_, _ = w.Write([]byte(`{"result":[{"id":"s1","name":"prod"}]}`))
		case "/organizations/org1/denied":
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	c, err := newTestConn(t, srv.URL, "org1", "keyid", "secret")
	if err != nil {
		t.Fatalf("connection: %v", err)
	}

	var services []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := c.Get(c.Context(), "/services", &services); err != nil {
		t.Fatalf("Get: %v", err)
	}
	if len(services) != 1 || services[0].ID != "s1" || services[0].Name != "prod" {
		t.Errorf("decoded services = %+v", services)
	}

	// A 403 becomes a PermissionError so callers can degrade to empty.
	var ignored []any
	err = c.Get(c.Context(), "/denied", &ignored)
	if !IsPermissionError(err) {
		t.Errorf("expected PermissionError for 403, got %v", err)
	}
}

func TestGetBadCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()
	c, _ := newTestConn(t, srv.URL, "org1", "wrong", "wrong")
	var out []any
	if err := c.Get(c.Context(), "/services", &out); !IsPermissionError(err) {
		t.Errorf("expected PermissionError for 401, got %v", err)
	}
}

func TestPermissionErrorCarriesStatus(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
		}))
		c, _ := newTestConn(t, srv.URL, "org1", "k", "s")
		var out []any
		err := c.Get(c.Context(), "/services", &out)
		srv.Close()
		var pe *PermissionError
		if !errors.As(err, &pe) || pe.StatusCode != code {
			t.Errorf("HTTP %d: got %v", code, err)
		}
	}
}

// Synthetic: cursor paging as the OpenAPI spec of the ClickPipes list
// describes it (result, nextCursor, `cursor` query parameter); no live
// organization was read.
func TestGetPagesFollowsCursor(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("cursor") {
		case "":
			_, _ = w.Write([]byte(`{"result":[{"id":"p1"},{"id":"p2"}],"nextCursor":"c2"}`))
		case "c2":
			_, _ = w.Write([]byte(`{"result":[{"id":"p3"}],"nextCursor":null}`))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()
	c, _ := newTestConn(t, srv.URL, "org1", "k", "s")

	var ids []string
	err := c.GetPages(c.Context(), "/services/s1/clickpipes", func(result json.RawMessage) error {
		var page []struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(result, &page); err != nil {
			return err
		}
		for _, p := range page {
			ids = append(ids, p.ID)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("GetPages: %v", err)
	}
	if strings.Join(ids, ",") != "p1,p2,p3" {
		t.Errorf("ids = %v, want p1,p2,p3", ids)
	}
}

// Synthetic: an API that keeps answering with the same cursor.
func TestGetPagesStopsOnRepeatedCursor(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(`{"result":[],"nextCursor":"same"}`))
	}))
	defer srv.Close()
	c, _ := newTestConn(t, srv.URL, "org1", "k", "s")

	err := c.GetPages(c.Context(), "/x", func(json.RawMessage) error { return nil })
	if err == nil {
		t.Fatal("expected an error for a repeated cursor")
	}
	if calls != 2 {
		t.Errorf("calls = %d, want 2", calls)
	}
}

// Synthetic: the Postgres CA endpoint answers with application/x-pem-file, not
// a JSON envelope.
func TestGetPEMReturnsBody(t *testing.T) {
	const pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/organizations/org1/postgres/pg1/caCertificates" || r.Header.Get("Accept") != "application/x-pem-file" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write([]byte(pem))
	}))
	defer srv.Close()
	c, _ := newTestConn(t, srv.URL, "org1", "k", "s")

	got, err := c.GetPEM(c.Context(), "/postgres/pg1/caCertificates")
	if err != nil {
		t.Fatalf("GetPEM: %v", err)
	}
	if got != pem {
		t.Errorf("GetPEM = %q, want %q", got, pem)
	}
}
