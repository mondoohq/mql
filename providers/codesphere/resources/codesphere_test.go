// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/codesphere/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// setStructuredErrors turns the feature on or off for one test.
func setStructuredErrors(t *testing.T, on bool) {
	t.Helper()
	off := []byte(mql.Features{byte(mql.ResourceContext)})
	t.Cleanup(func() { plugin.ReadFeatures(off) })
	if on {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		return
	}
	plugin.ReadFeatures(off)
}

// apiRoute is one canned answer of the fake API. A zero status is 200.
type apiRoute struct {
	status int
	body   string
}

// newTestRoot returns the root resource on a server that answers with routes,
// by request path. The real client builds the errors.
func newTestRoot(t *testing.T, routes map[string]apiRoute, options map[string]string) *mqlCodesphere {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.URL.Path
		if q := r.URL.RawQuery; q != "" {
			key += "?" + q
		}
		rt, ok := routes[key]
		if !ok {
			t.Errorf("unexpected request %s", key)
			rt.status = http.StatusTeapot
		}
		w.Header().Set("Content-Type", "application/json")
		if rt.status != 0 {
			w.WriteHeader(rt.status)
		}
		_, _ = w.Write([]byte(rt.body))
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Options:     map[string]string{connection.OptionAPIURL: srv.URL},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "token")},
	}
	for k, v := range options {
		conf.Options[k] = v
	}
	conn, err := connection.NewCodesphereConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	root, err := getRoot(&plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}})
	require.NoError(t, err)
	return root
}

func ptr[T any](v T) *T { return &v }

// Synthetic: repository URL shapes a workspace can be created from; no live
// Codesphere account was available.
func TestRedactGitURL(t *testing.T) {
	assert.Nil(t, redactGitURL(nil))

	cases := map[string]string{
		"https://github.com/acme/app.git":                        "https://github.com/acme/app.git",
		"https://ghp_secret@github.com/acme/app.git":             "https://xxxxx@github.com/acme/app.git",
		"https://x-access-token:ghp_secret@github.com/acme/app":  "https://xxxxx@github.com/acme/app",
		"ssh://git:hunter2@gitlab.example.com/acme/app.git":      "ssh://xxxxx@gitlab.example.com/acme/app.git",
		"ssh://git@gitlab.example.com/acme/app.git":              "ssh://git@gitlab.example.com/acme/app.git",
		"ssh://ghp_secret@gitlab.example.com/acme/app.git":       "ssh://xxxxx@gitlab.example.com/acme/app.git",
		"git://ghp_secret@git.example.com/acme/app.git":          "git://xxxxx@git.example.com/acme/app.git",
		"git@github.com:acme/app.git":                            "git@github.com:acme/app.git",
		"ghp_secret@github.com:acme/app.git":                     "xxxxx@github.com:acme/app.git",
		"":                                                       "",
		"not a url with a ghp_secret":                            "",
		"https://user:pa%zzss@github.com/acme/app.git (garbage)": "",
	}
	for in, want := range cases {
		got := redactGitURL(ptr(in))
		require.NotNil(t, got, in)
		assert.Equal(t, want, *got, in)
		assert.NotContains(t, *got, "secret", in)
		assert.NotContains(t, *got, "hunter2", in)
	}
}

// Synthetic: the numeric roles the Codesphere CLI maps (0 and -1 admin, 1
// member) plus a value it does not know.
func TestRoleName(t *testing.T) {
	assert.Equal(t, "admin", roleName(0))
	assert.Equal(t, "admin", roleName(-1))
	assert.Equal(t, "member", roleName(1))
	assert.Equal(t, "unknown(7)", roleName(7))
}

// Synthetic: an absent optional number stays null instead of reading as zero.
func TestFloatDataPtr(t *testing.T) {
	assert.Nil(t, floatDataPtr(nil).Value)
	assert.Equal(t, float64(2.5), floatDataPtr(ptr(float32(2.5))).Value)
}
