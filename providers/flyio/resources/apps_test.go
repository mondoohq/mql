// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: from https://docs.fly.io/api/machines/openapi.json, the App
// schema of GET /v1/apps.
func TestAppRecordDecodes(t *testing.T) {
	var rec appRecord
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "app_1", "internal_numeric_id": 42, "name": "my-app", "status": "deployed",
		"machine_count": 3, "volume_count": 1, "network": "default",
		"network_cidr": "fdaa:0:1234::/48",
		"organization": {"internal_numeric_id": 7, "name": "Acme", "slug": "acme"}
	}`), &rec))
	assert.Equal(t, "deployed", rec.Status)
	assert.Equal(t, int64(3), rec.MachineCount)
	assert.Equal(t, int64(1), rec.VolumeCount)
	assert.Equal(t, "fdaa:0:1234::/48", rec.NetworkCIDR)
	assert.Equal(t, "acme", rec.Organization.Slug)
}

func TestAppPathEscapesName(t *testing.T) {
	// Synthetic: a plain app name passes through unchanged.
	assert.Equal(t, "/v1/apps/my-app/secrets", appPath("my-app", "/secrets"))
	// Synthetic: a name with a path separator cannot reach another endpoint.
	assert.Equal(t, "/v1/apps/a%2F..%2Fb/secrets", appPath("a/../b", "/secrets"))
}

// Synthetic: from https://docs.fly.io/api/machines/openapi.json, GET
// /v1/apps and GET /v1/apps/{app_name}/secrets (AppSecrets). The server
// answers with a value only when show_secrets is set, as Fly does for a
// request from the app's own machine; the provider never sets it.
func TestAppSecretsNeverRequestValues(t *testing.T) {
	var secretRequests int
	runtime := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/apps":
			assert.Equal(t, "acme", r.URL.Query().Get("org_slug"))
			_, _ = io.WriteString(w, `{"apps":[{"id":"app_1","name":"my-app","status":"deployed","network":"default"}],"total_apps":1}`)
		case "/v1/apps/my-app/secrets":
			secretRequests++
			assert.False(t, r.URL.Query().Has("show_secrets"), "show_secrets must never be sent")
			value := ""
			if r.URL.Query().Get("show_secrets") == "true" {
				value = `,"value":"placeholder-value"`
			}
			_, _ = io.WriteString(w, `{"secrets":[{"name":"DATABASE_URL","digest":"a1b2c3d4","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-02-01T00:00:00Z"`+value+`}]}`)
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	})

	apps, err := listApps(runtime)
	require.NoError(t, err)
	require.Len(t, apps, 1)
	app := apps[0].(*mqlFlyioApp)
	assert.Equal(t, "my-app", app.Name.Data)

	secrets, err := app.secrets()
	require.NoError(t, err)
	require.Len(t, secrets, 1)
	secret := secrets[0].(*mqlFlyioAppSecret)
	assert.Equal(t, "DATABASE_URL", secret.Name.Data)
	assert.Equal(t, "a1b2c3d4", secret.Digest.Data)
	assert.Equal(t, 1, secretRequests)
}

// Synthetic: a 403 from the Machines API surfaces as a Forbidden error, not as
// an empty secret list.
func TestAppSecretsForbiddenIsAnError(t *testing.T) {
	runtime := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/apps" {
			_, _ = io.WriteString(w, `{"apps":[{"id":"app_1","name":"my-app"}]}`)
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
	})
	apps, err := listApps(runtime)
	require.NoError(t, err)
	_, err = apps[0].(*mqlFlyioApp).secrets()
	assert.True(t, errors.Is(err, llx.ErrForbidden))
}
