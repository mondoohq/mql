// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/okta/okta-sdk-golang/v6/okta"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/okta/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// The inputs are marshaled from the SDK's own application types, so the JSON
// keys read here are the ones the API serves rather than ones written by hand
// next to the decoder.
func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}

func TestDecodeOktaAppCryptoSettings(t *testing.T) {
	t.Run("SAML application", func(t *testing.T) {
		// Synthetic: no Okta org was available; values are ones the API
		// documents for these settings.
		settings := mustJSON(t, okta.SamlApplicationSettings{
			SignOn: &okta.SamlApplicationSettingsSignOn{
				SignatureAlgorithm: "RSA_SHA1",
				DigestAlgorithm:    "SHA1",
				AssertionEncryption: &okta.SamlAssertionEncryption{
					Enabled:               okta.PtrBool(true),
					EncryptionAlgorithm:   okta.PtrString("AES256_GCM"),
					KeyTransportAlgorithm: okta.PtrString("RSA_15"),
					X5c:                   []string{"MIIB"},
				},
				SpCertificate: &okta.SamlSpCertificate{X5c: []string{"MIIC"}},
			},
		})
		got := decodeOktaAppCryptoSettings("0oa1", settings, nil)
		signOn := got.Settings.SignOn
		assert.Equal(t, "RSA_SHA1", signOn.SignatureAlgorithm)
		assert.Equal(t, "SHA1", signOn.DigestAlgorithm)
		assert.True(t, signOn.AssertionEncryption.Enabled)
		assert.Equal(t, "AES256_GCM", signOn.AssertionEncryption.EncryptionAlgorithm)
		assert.Equal(t, "RSA_15", signOn.AssertionEncryption.KeyTransportAlgorithm)
		assert.Empty(t, got.Settings.OauthClient.IdTokenEncryptedResponseAlg)
		assert.Empty(t, got.Credentials.OauthClient.TokenEndpointAuthMethod)

		// The certificate accessors read the settings dict, not the struct.
		dict, err := convert.JsonToDict(settings)
		require.NoError(t, err)
		assert.Equal(t, []string{"MIIB"}, appSettingsX5c(dict, "signOn", "assertionEncryption", "x5c"))
		assert.Equal(t, []string{"MIIC"}, appSettingsX5c(dict, "signOn", "spCertificate", "x5c"))
	})

	t.Run("OIDC application", func(t *testing.T) {
		// Synthetic: no Okta org was available.
		settings := mustJSON(t, okta.OpenIdConnectApplicationSettings{
			OauthClient: &okta.OpenIdConnectApplicationSettingsClient{
				IdTokenEncryptedResponseAlg: okta.PtrString("RSA-OAEP-256"),
				RequestObjectSigningAlg:     okta.PtrString("RS256"),
			},
		})
		credentials := mustJSON(t, okta.OAuthApplicationCredentials{
			OauthClient: &okta.ApplicationCredentialsOAuthClient{
				TokenEndpointAuthMethod: okta.PtrString("private_key_jwt"),
			},
		})
		got := decodeOktaAppCryptoSettings("0oa2", settings, credentials)
		assert.Equal(t, "RSA-OAEP-256", got.Settings.OauthClient.IdTokenEncryptedResponseAlg)
		assert.Equal(t, "RS256", got.Settings.OauthClient.RequestObjectSigningAlg)
		assert.Equal(t, "private_key_jwt", got.Credentials.OauthClient.TokenEndpointAuthMethod)
		assert.Empty(t, got.Settings.SignOn.SignatureAlgorithm)
		assert.False(t, got.Settings.SignOn.AssertionEncryption.Enabled)
	})

	t.Run("absent and null blocks read empty", func(t *testing.T) {
		got := decodeOktaAppCryptoSettings("0oa3", nil, json.RawMessage("null"))
		assert.Equal(t, &oktaAppCryptoSettings{}, got)
	})

	t.Run("unexpected shape is left empty instead of failing", func(t *testing.T) {
		// Synthetic: signOn as a string, which no application type serves.
		got := decodeOktaAppCryptoSettings("0oa4",
			json.RawMessage(`{"signOn":"x"}`),
			json.RawMessage(`{"oauthClient":{"token_endpoint_auth_method":"none"}}`))
		assert.Empty(t, got.Settings.SignOn.SignatureAlgorithm)
		assert.Equal(t, "none", got.Credentials.OauthClient.TokenEndpointAuthMethod)
	})
}

func TestAppSettingsX5c(t *testing.T) {
	assert.Nil(t, appSettingsX5c(nil, "signOn", "spCertificate", "x5c"))
	assert.Nil(t, appSettingsX5c(map[string]any{"signOn": "x"}, "signOn", "spCertificate", "x5c"))
	assert.Nil(t, appSettingsX5c(map[string]any{"signOn": map[string]any{}}, "signOn", "spCertificate", "x5c"))
}

// oktaTestRuntime connects to an Okta stand-in served by handler.
func oktaTestRuntime(t *testing.T, handler http.HandlerFunc) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)

	host := strings.TrimPrefix(srv.URL, "https://")
	conn, err := connection.NewOktaConnection(1, &inventory.Asset{}, &inventory.Config{
		Type:        "okta",
		Options:     map[string]string{"organization": host},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "test-token")},
	})
	require.NoError(t, err)
	// The SDK keeps only the hostname of the org URL, so the port of the test
	// server has to be set as the host override.
	config := conn.Client().GetConfig()
	config.Host = host
	config.HTTPClient = srv.Client()

	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// oktaAppPages answers every listing with the given pages, joined by Link
// headers. A page of "403" is refused.
func oktaAppPages(pages ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		n := 0
		_, _ = fmt.Sscanf(r.URL.Query().Get("after"), "p%d", &n)
		if pages[n] == "403" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"errorCode":"E0000006","errorSummary":"You do not have permission"}`))
			return
		}
		if n+1 < len(pages) {
			w.Header().Set("Link", fmt.Sprintf(`<https://%s%s?after=p%d&limit=200>; rel="next"`, r.Host, r.URL.Path, n+1))
		}
		_, _ = w.Write([]byte(pages[n]))
	}
}

func oktaAppLabels(list []any) []string {
	labels := []string{}
	for _, item := range list {
		labels = append(labels, item.(*mqlOktaApplication).Label.Data)
	}
	return labels
}

const (
	oktaGoodApp1 = `{"id":"0oa1","name":"slack","label":"Slack","status":"ACTIVE","signOnMode":"SAML_2_0"}`
	oktaGoodApp2 = `{"id":"0oa2","name":"zoomus","label":"Zoom","status":"ACTIVE","signOnMode":"SAML_2_0"}`
)

// Synthetic: applications that deviate from Okta's schema; no org showed the
// wrongly typed values. Each stands between two regular applications, which
// have to be listed whatever it holds.
func TestOktaApplicationsKeepsDeviatingApp(t *testing.T) {
	tests := []struct {
		name string
		app  string
		// unreadable are the fields that must report malformed data.
		unreadable []string
	}{
		{"bookmark without a url", `{"id":"0oaX","label":"Odd","status":"ACTIVE","signOnMode":"BOOKMARK","settings":{"app":{}}}`, nil},
		{"unknown sign-on mode", `{"id":"0oaX","label":"Odd","status":"ACTIVE","signOnMode":"FUTURE_MODE"}`, nil},
		{"features is not a list", `{"id":"0oaX","label":"Odd","status":"ACTIVE","features":"GROUP_PUSH"}`, []string{"features"}},
		{"created is not a time", `{"id":"0oaX","label":"Odd","status":"ACTIVE","created":""}`, []string{"created"}},
		{
			"settings is not an object", `{"id":"0oaX","label":"Odd","status":"ACTIVE","settings":"none"}`,
			append([]string{"settings"}, oktaApplicationDerivedFields["settings"]...),
		},
		{
			"universal logout is not an object", `{"id":"0oaX","label":"Odd","status":"ACTIVE","universalLogout":true}`,
			[]string{"universalLogoutStatus", "universalLogoutSupportType", "universalLogoutProtocol", "universalLogoutIdentityStack"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runtime := oktaTestRuntime(t, oktaAppPages("["+oktaGoodApp1+","+tt.app+"]", "["+oktaGoodApp2+"]"))
			list, err := (&mqlOkta{MqlRuntime: runtime}).applications()
			require.NoError(t, err)
			require.Equal(t, []string{"Slack", "Odd", "Zoom"}, oktaAppLabels(list))
			assert.Equal(t, "ACTIVE", list[1].(*mqlOktaApplication).Status.Data)

			raw, err := decodeOktaApplication(json.RawMessage(tt.app))
			require.NoError(t, err)
			var unreadable []string
			for name, arg := range oktaApplicationArgs(raw) {
				if arg.Error != nil {
					assert.ErrorIs(t, arg.Error, llx.ErrMalformedData)
					unreadable = append(unreadable, name)
				}
			}
			assert.ElementsMatch(t, tt.unreadable, unreadable)
		})
	}

	t.Run("the resource field carries the error", func(t *testing.T) {
		runtime := oktaTestRuntime(t, oktaAppPages(`[{"id":"0oaX","label":"Odd","settings":[]}]`))
		list, err := (&mqlOkta{MqlRuntime: runtime}).applications()
		require.NoError(t, err)
		require.Len(t, list, 1)
		app := list[0].(*mqlOktaApplication)
		assert.ErrorIs(t, app.Settings.Error, llx.ErrMalformedData)
		assert.ErrorIs(t, app.SamlAssertionEncryptionEnabled.Error, llx.ErrMalformedData)
		assert.NoError(t, app.Credentials.Error)
	})
}

// Synthetic: elements that cannot be told apart as applications; no org showed
// them. The rest is listed and the list says that it is incomplete.
func TestOktaApplicationsReportsUndecodableElement(t *testing.T) {
	for name, element := range map[string]string{
		"null":          `null`,
		"not an object": `"0oaX"`,
		"no id":         `{"label":"Odd"}`,
		"numeric id":    `{"id":7,"label":"Odd"}`,
	} {
		t.Run(name, func(t *testing.T) {
			runtime := oktaTestRuntime(t, oktaAppPages("["+oktaGoodApp1+"]", "["+element+","+oktaGoodApp2+"]"))

			list, err := (&mqlOkta{MqlRuntime: runtime}).applications()
			assert.Equal(t, []string{"Slack", "Zoom"}, oktaAppLabels(list))
			gaps, partial := llx.CoverageGapsOf(err)
			require.True(t, partial, "got %v", err)
			require.Len(t, gaps, 1)
			assert.ErrorIs(t, gaps[0], llx.ErrMalformedData)
			assert.Contains(t, gaps[0].Error(), "cannot read 1 of 3 applications: application at position 2")

			group := &mqlOktaGroup{MqlRuntime: runtime}
			group.Id = plugin.TValue[string]{Data: "00g1", State: plugin.StateIsSet}
			list, err = group.applications()
			assert.Equal(t, []string{"Slack", "Zoom"}, oktaAppLabels(list))
			_, partial = llx.CoverageGapsOf(err)
			assert.True(t, partial, "got %v", err)
		})
	}

	t.Run("nothing readable is not an empty org", func(t *testing.T) {
		runtime := oktaTestRuntime(t, oktaAppPages(`[null]`))
		field := plugin.GetOrCompute(&plugin.TValue[[]any]{}, (&mqlOkta{MqlRuntime: runtime}).applications)
		assert.NoError(t, field.Error)
		assert.Len(t, field.CoverageGaps, 1)
	})
}

// Synthetic: Okta's documented answer to a token without the permission.
func TestOktaApplicationsRefused(t *testing.T) {
	for name, pages := range map[string][]string{
		"first page": {"403"},
		"later page": {"[" + oktaGoodApp1 + "]", "403"},
	} {
		t.Run(name, func(t *testing.T) {
			list, err := (&mqlOkta{MqlRuntime: oktaTestRuntime(t, oktaAppPages(pages...))}).applications()
			assert.ErrorIs(t, err, llx.ErrForbidden)
			assert.Nil(t, list)
			_, partial := llx.CoverageGapsOf(err)
			assert.False(t, partial, "a refused listing is not a partial one")
		})
	}
}

func TestOktaApplicationsEmpty(t *testing.T) {
	// Synthetic: an org without applications.
	list, err := (&mqlOkta{MqlRuntime: oktaTestRuntime(t, oktaAppPages(`[]`))}).applications()
	require.NoError(t, err)
	assert.Nil(t, list)
}

// Synthetic: the initial lookup of one application takes the same decoder.
func TestInitOktaApplicationDeviating(t *testing.T) {
	lookup := func(body string) (plugin.Resource, error) {
		return NewResource(oktaTestRuntime(t, oktaAppPages(body)), "okta.application",
			map[string]*llx.RawData{"id": llx.StringData("0oaX")})
	}

	res, err := lookup(`{"id":"0oaX","label":"Odd","features":"GROUP_PUSH"}`)
	require.NoError(t, err)
	assert.Equal(t, "Odd", res.(*mqlOktaApplication).Label.Data)
	assert.ErrorIs(t, res.(*mqlOktaApplication).Features.Error, llx.ErrMalformedData)

	_, err = lookup(`null`)
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}

// Synthetic: one well-formed application per sign-on mode, each accepted by the
// SDK's strict union. The fields must be the same whether the element is
// decoded directly or goes through the union first.
func TestOktaApplicationArgsMatchSDKUnion(t *testing.T) {
	const common = `"created":"2026-01-01T00:00:00.000Z","lastUpdated":"2026-01-02T00:00:00.000Z","status":"ACTIVE",
		"features":["GROUP_PUSH"],"licensing":{"seatCount":5},"profile":{"team":"it"},"visibility":{"autoSubmitToolbar":true},
		"universalLogout":{"status":"ENABLED","supportType":"FULL","protocol":"OIDC_BACKCHANNEL","identityStack":"NOT_SHARED"}`
	for mode, rest := range map[string]string{
		"AUTO_LOGIN":            `"name":"custom_swa","settings":{"signOn":{"loginUrl":"https://a.example.com","redirectUrl":"https://b.example.com"}}`,
		"BASIC_AUTH":            `"name":"template_basic_auth","settings":{"app":{"url":"https://a.example.com","authURL":"https://b.example.com"}}`,
		"BOOKMARK":              `"name":"bookmark","settings":{"app":{"url":"https://a.example.com","requestIntegration":false}}`,
		"BROWSER_PLUGIN":        `"name":"template_swa","settings":{"app":{"url":"https://a.example.com","buttonField":"b","passwordField":"p","usernameField":"u"}}`,
		"OPENID_CONNECT":        `"name":"oidc_client","credentials":{"oauthClient":{"client_id":"0oa1","token_endpoint_auth_method":"private_key_jwt"}},"settings":{"oauthClient":{"grant_types":["authorization_code"],"application_type":"web"}}`,
		"SAML_1_1":              `"name":"legacy_saml","settings":{"app":{}}`,
		"SAML_2_0":              `"name":"custom_saml","settings":{"signOn":` + strings.Replace(samlSignOn, "{", `{"allowMultipleAcsEndpoints":false,`, 1) + `}`,
		"SECURE_PASSWORD_STORE": `"name":"template_sps","settings":{"app":{"url":"https://a.example.com","passwordField":"p","usernameField":"u"}}`,
		"WS_FEDERATION": `"name":"template_wsfed","settings":{"app":{"attributeStatements":"","audienceRestriction":"a","authnContextClassRef":"c",
			"groupFilter":"","groupName":"","groupValueFormat":"windowsDomainQualifiedName","nameIDFormat":"n","siteURL":"https://a.example.com",
			"usernameAttribute":"username","wReplyOverride":false,"wReplyURL":"https://b.example.com"}}`,
	} {
		t.Run(mode, func(t *testing.T) {
			element := `{"id":"0oa1","label":"App","signOnMode":"` + mode + `",` + common + `,` + rest + `}`

			var union okta.ListApplications200ResponseInner
			require.NoError(t, json.Unmarshal([]byte(element), &union), "the fixture has to be well-formed for the SDK")
			remarshaled, err := json.Marshal(union)
			require.NoError(t, err)

			viaUnion, err := decodeOktaApplication(remarshaled)
			require.NoError(t, err)
			direct, err := decodeOktaApplication(json.RawMessage(element))
			require.NoError(t, err)
			assert.Equal(t, oktaApplicationArgs(viaUnion), oktaApplicationArgs(direct))
			assert.Equal(t, mode, direct.SignOnMode)
			assert.NotEmpty(t, direct.Settings)
		})
	}
}
