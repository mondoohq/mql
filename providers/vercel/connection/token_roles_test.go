// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func equal(t *testing.T, want, got any) {
	t.Helper()
	if !reflect.DeepEqual(want, got) {
		t.Errorf("want %v, got %v", want, got)
	}
}

func noError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func isKind(t *testing.T, err, kind error) {
	t.Helper()
	if !errors.Is(err, kind) {
		t.Errorf("want %v, got %v", kind, err)
	}
}

func TestTokenRoles(t *testing.T) {
	t.Setenv("VERCEL_TOKEN", "")
	t.Setenv("VERCEL_API_TOKEN", "")

	cases := []struct {
		name            string
		creds           []*vault.Credential
		wantToken       string
		wantElevated    string
		wantIntegration bool
	}{
		{
			name:      "untagged token",
			creds:     []*vault.Credential{vault.NewPasswordCredential("", "pat")},
			wantToken: "pat",
		},
		{
			name:      "a token with any other user is an access token",
			creds:     []*vault.Credential{vault.NewPasswordCredential("someone", "pat")},
			wantToken: "pat",
		},
		{
			name: "untagged token with an elevated token",
			creds: []*vault.Credential{
				vault.NewPasswordCredential("", "pat"),
				vault.NewPasswordCredential(ElevatedTokenUser, "elevated"),
			},
			wantToken:    "pat",
			wantElevated: "elevated",
		},
		{
			name: "integration token with an elevated token",
			creds: []*vault.Credential{
				vault.NewPasswordCredential(ElevatedTokenUser, "elevated"),
				vault.NewPasswordCredential(IntegrationTokenUser, "install"),
			},
			wantToken:       "install",
			wantElevated:    "elevated",
			wantIntegration: true,
		},
		{
			name: "integration token wins over an untagged token in any order",
			creds: []*vault.Credential{
				vault.NewPasswordCredential(IntegrationTokenUser, "install"),
				vault.NewPasswordCredential("", "pat"),
			},
			wantToken:       "install",
			wantIntegration: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := NewVercelConnection(1, &inventory.Asset{}, &inventory.Config{Credentials: tc.creds})
			noError(t, err)
			equal(t, tc.wantToken, conn.token)
			equal(t, tc.wantElevated, conn.elevatedToken)
			equal(t, tc.wantIntegration, conn.integration)
			equal(t, tc.wantIntegration, conn.StructuredErrors())
		})
	}

	t.Run("an elevated token alone is not enough", func(t *testing.T) {
		// Keep the developer's own Vercel CLI login out of the fallback.
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		t.Setenv("XDG_DATA_HOME", filepath.Join(home, "data"))
		t.Setenv("XDG_DATA_DIRS", "")
		_, err := NewVercelConnection(1, &inventory.Asset{}, &inventory.Config{Credentials: []*vault.Credential{
			vault.NewPasswordCredential(ElevatedTokenUser, "elevated"),
		}})
		if err == nil {
			t.Fatal("want an error")
		}
	})
}

func TestElevatedReadsUseTheElevatedToken(t *testing.T) {
	seen := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen[r.URL.Path] = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	conn := testConn(srv)
	conn.token = "install"
	conn.elevatedToken = "elevated"
	for _, p := range []string{"/v1/security/firewall/config/active", "/v1/env", "/v10/projects/prj_1/env", "/v9/projects/prj_1", "/v10/projects"} {
		noError(t, conn.Get(context.Background(), p, nil, nil))
	}
	equal(t, map[string]string{
		"/v1/security/firewall/config/active": "elevated",
		"/v1/env":                             "elevated",
		"/v10/projects/prj_1/env":             "elevated",
		"/v9/projects/prj_1":                  "install",
		"/v10/projects":                       "install",
	}, seen)

	conn.elevatedToken = ""
	noError(t, conn.Get(context.Background(), "/v1/security/firewall/config/active", nil, nil))
	equal(t, "install", seen["/v1/security/firewall/config/active"])
}

func TestClassify(t *testing.T) {
	refused := func(status int, path string) error {
		return &APIError{StatusCode: status, Path: path, Code: "forbidden"}
	}

	t.Run("an integration without an elevated token is told to add one", func(t *testing.T) {
		conn := &VercelConnection{integration: true}
		err := conn.Classify(refused(http.StatusForbidden, "/v1/security/firewall/config/active"))
		isKind(t, err, llx.ErrForbidden)
		if !strings.Contains(err.Error(), "add an elevated token") {
			t.Errorf("want a hint to add an elevated token, got %q", err)
		}
		d := llx.ErrorDetailOf(err)
		if d == nil {
			t.Fatal("want an error detail")
		}
		equal(t, []string{"firewall:read"}, d.Permissions)
	})

	t.Run("a refused elevated token is not told to add one", func(t *testing.T) {
		conn := &VercelConnection{integration: true, elevatedToken: "elevated"}
		err := conn.Classify(refused(http.StatusForbidden, "/v10/projects/prj_1/env"))
		isKind(t, err, llx.ErrForbidden)
		if strings.Contains(err.Error(), "add an elevated token") {
			t.Errorf("want no hint, got %q", err)
		}
	})

	t.Run("other kinds", func(t *testing.T) {
		conn := &VercelConnection{}
		isKind(t, conn.Classify(refused(http.StatusUnauthorized, "/v2/user")), llx.ErrUnauthenticated)
		isKind(t, conn.Classify(refused(http.StatusForbidden, "/v2/teams")), llx.ErrForbidden)
		isKind(t, conn.Classify(refused(http.StatusTooManyRequests, "/v2/teams")), llx.ErrTooManyRequests)
		other := errors.New("boom")
		equal(t, other, conn.Classify(other))
	})
}
