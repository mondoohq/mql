// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/okta/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// samlSignOn is a SAML signOn block holding every property the SDK model
// requires except allowMultipleAcsEndpoints, which not every app returns.
const samlSignOn = `{
	"assertionSigned": true,
	"audience": "https://sp.example.com",
	"authnContextClassRef": "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
	"destination": "https://sp.example.com/acs",
	"digestAlgorithm": "SHA256",
	"honorForceAuthn": true,
	"idpIssuer": "http://www.okta.com/${org.externalKey}",
	"recipient": "https://sp.example.com/acs",
	"requestCompressed": false,
	"responseSigned": true,
	"signatureAlgorithm": "RSA_SHA256",
	"ssoAcsUrl": "https://sp.example.com/acs",
	"subjectNameIdFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified",
	"subjectNameIdTemplate": "${user.userName}"
}`

var testApps = map[string]string{
	"0oaSaml": `{"id":"0oaSaml","name":"custom_saml","label":"SAML without ACS flag","status":"ACTIVE",
		"signOnMode":"SAML_2_0","settings":{"signOn":` + samlSignOn + `}}`,
	"0oaBasic": `{"id":"0oaBasic","name":"template_basic_auth","label":"Basic","status":"ACTIVE",
		"signOnMode":"BASIC_AUTH","settings":{"app":{"url":"https://example.com/login.html","authURL":"https://example.com/auth.html"}}}`,
	"0oaBookmark": `{"id":"0oaBookmark","name":"bookmark","label":"Bookmark","status":"ACTIVE",
		"signOnMode":"BOOKMARK","settings":{"app":{"url":"https://example.com"}}}`,
	"0oaPlugin": `{"id":"0oaPlugin","name":"catalog_plugin_app","label":"Plugin","status":"ACTIVE",
		"signOnMode":"BROWSER_PLUGIN","settings":{"app":{}}}`,
	"0oaOidc": `{"id":"0oaOidc","name":"catalog_oidc_app","label":"OIDC","status":"INACTIVE",
		"signOnMode":"OPENID_CONNECT","settings":{"app":{}}}`,
}

// newAppsTestRuntime serves the application endpoints from an Okta stand-in.
// Both list endpoints answer in two pages joined by a Link header.
func newAppsTestRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("Authorization") != "SSWS test-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/groups/00gDenied/apps":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errorCode":"E0000006","errorSummary":"Forbidden"}`))
		case "/api/v1/apps", "/api/v1/groups/00g1/apps":
			ids := []string{"0oaSaml", "0oaBasic", "0oaBookmark"}
			if r.URL.Query().Get("after") == "page2" {
				ids = []string{"0oaPlugin", "0oaOidc"}
			} else {
				w.Header().Add("Link", fmt.Sprintf(`<https://%s%s?after=page2&limit=200>; rel="next"`, r.Host, r.URL.Path))
			}
			apps := make([]string, len(ids))
			for i, id := range ids {
				apps[i] = testApps[id]
			}
			_, _ = w.Write([]byte("[" + strings.Join(apps, ",") + "]"))
		default:
			if app, ok := testApps[strings.TrimPrefix(r.URL.Path, "/api/v1/apps/")]; ok {
				_, _ = w.Write([]byte(app))
				return
			}
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"errorCode":"E0000007","errorSummary":"Not found"}`))
		}
	}))
	t.Cleanup(srv.Close)

	conn, err := connection.NewOktaConnection(1, &inventory.Asset{}, &inventory.Config{
		Type:        "okta",
		Options:     map[string]string{"organization": strings.TrimPrefix(srv.URL, "https://")},
		Credentials: []*vault.Credential{{Type: vault.CredentialType_password, Secret: []byte("test-token")}},
	})
	require.NoError(t, err)
	// The SDK keeps only the hostname of the org URL, so the port of the test
	// server has to be set as the host override.
	config := conn.Client().GetConfig()
	config.Host = strings.TrimPrefix(srv.URL, "https://")
	config.HTTPClient = srv.Client()

	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

func assertAllTestApps(t *testing.T, list []any) {
	t.Helper()
	got := map[string]*mqlOktaApplication{}
	for _, item := range list {
		app := item.(*mqlOktaApplication)
		got[app.Id.Data] = app
	}
	require.Len(t, got, len(testApps))
	require.Len(t, list, len(testApps))

	saml := got["0oaSaml"]
	require.NotNil(t, saml)
	assert.Equal(t, "SAML_2_0", saml.SignOnMode.Data)
	assert.Equal(t, "RSA_SHA256", saml.SamlSignatureAlgorithm.Data)
	for id, mode := range map[string]string{
		"0oaBasic":    "BASIC_AUTH",
		"0oaBookmark": "BOOKMARK",
		"0oaPlugin":   "BROWSER_PLUGIN",
		"0oaOidc":     "OPENID_CONNECT",
	} {
		require.Contains(t, got, id)
		assert.Equal(t, mode, got[id].SignOnMode.Data)
	}
}

func TestOktaApplicationsList(t *testing.T) {
	runtime := newAppsTestRuntime(t)
	root := &mqlOkta{MqlRuntime: runtime}

	list, err := root.applications()
	require.NoError(t, err)
	assertAllTestApps(t, list)
}

func TestOktaGroupApplications(t *testing.T) {
	runtime := newAppsTestRuntime(t)
	group := &mqlOktaGroup{MqlRuntime: runtime}
	group.Id = plugin.TValue[string]{Data: "00g1", State: plugin.StateIsSet}

	list, err := group.applications()
	require.NoError(t, err)
	assertAllTestApps(t, list)
}

func TestOktaGroupApplicationsForbidden(t *testing.T) {
	group := &mqlOktaGroup{MqlRuntime: newAppsTestRuntime(t)}
	group.Id = plugin.TValue[string]{Data: "00gDenied", State: plugin.StateIsSet}

	list, err := group.applications()
	require.NoError(t, err)
	assert.Nil(t, list)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, group.Applications.State)
}

func TestInitOktaApplication(t *testing.T) {
	for id := range testApps {
		t.Run(id, func(t *testing.T) {
			res, err := NewResource(newAppsTestRuntime(t), "okta.application", map[string]*llx.RawData{
				"id": llx.StringData(id),
			})
			require.NoError(t, err)
			app := res.(*mqlOktaApplication)
			assert.Equal(t, id, app.Id.Data)
			assert.NotEmpty(t, app.SignOnMode.Data)
			assert.NotEmpty(t, app.Label.Data)
		})
	}

	t.Run("missing application", func(t *testing.T) {
		_, err := NewResource(newAppsTestRuntime(t), "okta.application", map[string]*llx.RawData{
			"id": llx.StringData("0oaGone"),
		})
		assert.ErrorIs(t, err, errOktaResourceNotFound)
	})
}
