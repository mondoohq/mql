// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/databricks/databricks-sdk-go/service/settingsv2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: settings v2 responses shaped after the SDK's Setting struct tags;
// no workspace was scanned.
func TestRepoAllowlistPermissionOf(t *testing.T) {
	tests := []struct {
		name string
		body string
		want *string
	}{
		{
			name: "effective value wins over the configured one",
			body: `{"name":"repo_allowlist_permission","repo_allowlist_permission":{"permission":"ALL_REPOS"},"effective_repo_allowlist_permission":{"permission":"ALLOWLISTED_CLONE_COMMIT_PUSH"}}`,
			want: func() *string { v := "ALLOWLISTED_CLONE_COMMIT_PUSH"; return &v }(),
		},
		{
			name: "only the effective value is set",
			body: `{"name":"repo_allowlist_permission","effective_repo_allowlist_permission":{"permission":"ALLOWLISTED_COMMIT_PUSH"}}`,
			want: func() *string { v := "ALLOWLISTED_COMMIT_PUSH"; return &v }(),
		},
		{
			name: "no effective value is null",
			body: `{"name":"repo_allowlist_permission","repo_allowlist_permission":{"permission":"ALL_REPOS"}}`,
			want: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var s settingsv2.Setting
			if err := json.Unmarshal([]byte(tc.body), &s); err != nil {
				t.Fatal(err)
			}
			got := repoAllowlistPermissionOf(&s)
			switch {
			case tc.want == nil && got != nil:
				t.Fatalf("repoAllowlistPermissionOf() = %q, want null", *got)
			case tc.want != nil && got == nil:
				t.Fatalf("repoAllowlistPermissionOf() = null, want %q", *tc.want)
			case tc.want != nil && *got != *tc.want:
				t.Fatalf("repoAllowlistPermissionOf() = %q, want %q", *got, *tc.want)
			}
		})
	}
	if got := repoAllowlistPermissionOf(nil); got != nil {
		t.Fatalf("repoAllowlistPermissionOf(nil) = %q, want null", *got)
	}
}

const testWorkspaceConfPath = "/api/2.0/workspace-conf"

// workspaceConfHandler serves the workspace conf the way the API does: values
// are strings, and one key the workspace does not know fails the whole request.
func workspaceConfHandler(calls *int, conf map[string]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		*calls++
		w.Header().Set("Content-Type", "application/json")
		out := map[string]string{}
		for _, key := range strings.Split(r.URL.Query().Get("keys"), ",") {
			v, ok := conf[key]
			if !ok {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error_code":"BAD_REQUEST","message":"Invalid keys"}`))
				return
			}
			out[key] = v
		}
		_ = json.NewEncoder(w).Encode(out)
	}
}

// Synthetic: a fake workspace conf API; no workspace was scanned.
func TestWorkspaceConfFields(t *testing.T) {
	conf := func() map[string]string {
		return map[string]string{
			"enableTokensConfig":                               "true",
			"maxTokenLifetimeDays":                             "90",
			"enableIpAccessLists":                              "true",
			"enableDeprecatedGlobalInitScripts":                "false",
			"enableDeprecatedClusterNamedInitScripts":          "false",
			"storeInteractiveNotebookResultsInCustomerAccount": "true",
		}
	}

	t.Run("every key is read in one request", func(t *testing.T) {
		var calls int
		mux := http.NewServeMux()
		mux.HandleFunc(testWorkspaceConfPath, workspaceConfHandler(&calls, conf()))
		runtime := workspaceTestRuntime(t, mux)

		// The resource named on its own reads the same settings as the field.
		res, err := NewResource(runtime, "databricks.workspaceConf", map[string]*llx.RawData{})
		require.NoError(t, err)
		r := res.(*mqlDatabricksWorkspaceConf)
		viaField, err := (&mqlDatabricks{MqlRuntime: runtime}).workspaceSettings()
		require.NoError(t, err)
		assert.Same(t, r, viaField)

		assert.Equal(t, true, r.GetTokensEnabled().Data)
		assert.Equal(t, int64(90), r.GetMaxTokenLifetimeDays().Data)
		assert.Equal(t, true, r.GetIpAccessListsEnabled().Data)
		assert.False(t, r.GetDeprecatedGlobalInitScriptsEnabled().IsNull())
		assert.Equal(t, false, r.GetDeprecatedGlobalInitScriptsEnabled().Data)
		assert.False(t, r.GetDeprecatedClusterNamedInitScriptsEnabled().IsNull())
		assert.Equal(t, true, r.GetStoreInteractiveNotebookResultsInCustomerAccount().Data)
		assert.Equal(t, 1, calls)
	})

	t.Run("a key the workspace does not know blanks only its own field", func(t *testing.T) {
		var calls int
		c := conf()
		delete(c, "storeInteractiveNotebookResultsInCustomerAccount")
		mux := http.NewServeMux()
		mux.HandleFunc(testWorkspaceConfPath, workspaceConfHandler(&calls, c))
		r, err := (&mqlDatabricks{MqlRuntime: workspaceTestRuntime(t, mux)}).workspaceSettings()
		require.NoError(t, err)

		unknown := r.GetStoreInteractiveNotebookResultsInCustomerAccount()
		require.NoError(t, unknown.Error)
		assert.True(t, unknown.IsNull())
		assert.Equal(t, true, r.GetTokensEnabled().Data)
		assert.Equal(t, true, r.GetIpAccessListsEnabled().Data)
	})

	refused := func(status int) *mqlDatabricksWorkspaceConf {
		mux := http.NewServeMux()
		mux.HandleFunc(testWorkspaceConfPath, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error_code":"X","message":"refused"}`))
		})
		r, err := (&mqlDatabricks{MqlRuntime: workspaceTestRuntime(t, mux)}).workspaceSettings()
		require.NoError(t, err)
		return r
	}

	t.Run("a refusal is null without structured errors", func(t *testing.T) {
		r := refused(http.StatusForbidden)
		for _, f := range []*plugin.TValue[bool]{r.GetTokensEnabled(), r.GetIpAccessListsEnabled()} {
			require.NoError(t, f.Error)
			assert.True(t, f.IsNull())
		}
		days := r.GetMaxTokenLifetimeDays()
		require.NoError(t, days.Error)
		assert.True(t, days.IsNull())
	})

	t.Run("a refusal is classified with structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
		r := refused(http.StatusForbidden)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(r.GetIpAccessListsEnabled().Error))
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(r.GetMaxTokenLifetimeDays().Error))
	})

	t.Run("any other failure is an error either way", func(t *testing.T) {
		require.Error(t, refused(http.StatusConflict).GetTokensEnabled().Error)
	})
}
