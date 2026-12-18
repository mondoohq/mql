// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	heroku "github.com/heroku/heroku-go/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestDrainURLParts(t *testing.T) {
	tests := []struct {
		name, raw, scheme, host string
	}{
		// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#log-drain-list
		{"documented example", "https://example.com/drain", "https", "example.com"},
		// Synthetic: syslog drains from https://devcenter.heroku.com/articles/log-drains
		{"syslog tls", "syslog+tls://logs.example.com:6514", "syslog+tls", "logs.example.com:6514"},
		{"plain syslog", "syslog://logs.example.com:514", "syslog", "logs.example.com:514"},
		// Synthetic: credentials, path and query never reach the result.
		{"credentials dropped", "https://user:s3cr3t@logs.example.com/drain?token=abc", "https", "logs.example.com"},
		{"scheme lower-cased", "HTTPS://Logs.Example.com/x", "https", "Logs.Example.com"},
		// Synthetic: values that are not URLs yield nothing rather than the raw value.
		{"no host", "not a url", "", ""},
		{"empty", "", "", ""},
		{"invalid", "http://[::1", "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme, host := urlParts(tc.raw)
			assert.Equal(t, tc.scheme, scheme)
			assert.Equal(t, tc.host, host)
		})
	}
}

func TestDomainServedBy(t *testing.T) {
	// Synthetic: the domain names the endpoint.
	assert.True(t, domainServedBy("d1", "www.example.com", "e1", "e1", nil))
	// Synthetic: the endpoint lists the domain by id or by hostname.
	assert.True(t, domainServedBy("d1", "www.example.com", "", "e1", []string{"d1"}))
	assert.True(t, domainServedBy("d1", "www.example.com", "", "e1", []string{"WWW.example.com"}))
	// Synthetic: another endpoint's domain, and an empty list entry.
	assert.False(t, domainServedBy("d1", "www.example.com", "e2", "e1", []string{"d2", ""}))
	assert.False(t, domainServedBy("d1", "www.example.com", "", "e1", nil))
}

func TestAnyStrings(t *testing.T) {
	// Synthetic: `cert_domains` decodes as []interface{} in the SDK.
	assert.Equal(t, []string{"a.example.com", "b.example.com"}, anyStrings([]any{"a.example.com", 3, nil, "b.example.com"}))
	assert.Equal(t, []string{}, anyStrings(nil))
}

func webApp(t *testing.T, env *testEnv) *mqlHerokuApp {
	t.Helper()
	env.serveJSON("GET /apps", appsJSON)
	apps := env.root(t).GetApps()
	require.NoError(t, apps.Error)
	return apps.Data[0].(*mqlHerokuApp)
}

func TestAppConfigVarNames(t *testing.T) {
	env := setupTestEnv(t)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#config-vars-info-for-app
	env.serveJSON("GET /apps/app-1/config-vars", `{"SECRET_KEY_BASE":"s3cr3t-value","FOO":"bar","DATABASE_URL":"postgres://u:p@h/db"}`)

	names := webApp(t, env).GetConfigVarNames()
	require.NoError(t, names.Error)
	assert.Equal(t, []any{"DATABASE_URL", "FOO", "SECRET_KEY_BASE"}, names.Data)
}

func TestAppConfigVarNamesRefused(t *testing.T) {
	env := setupTestEnv(t)
	env.serveError("GET /apps/app-1/config-vars", 403, "forbidden")

	names := webApp(t, env).GetConfigVarNames()
	require.Error(t, names.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(names.Error))
}

func TestAppCollaborators(t *testing.T) {
	env := setupTestEnv(t)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#collaborator-list
	env.serveJSON("GET /apps/app-1/collaborators", `[
	 {"app":{"id":"app-1","name":"web"},"created_at":"2012-01-01T12:00:00Z","id":"c-1",
	  "permissions":[{"description":"Can view","name":"view"},{"description":"Can deploy","name":"deploy"}],
	  "role":"member","updated_at":"2012-01-01T12:00:00Z","user":{"email":"dev@example.com","federated":false,"id":"user-1"}},
	 {"app":{"id":"app-1","name":"web"},"created_at":"2012-01-01T12:00:00Z","id":"c-2","permissions":[],
	  "role":null,"updated_at":"2012-01-01T12:00:00Z","user":{"email":"ext@example.com","federated":true,"id":"user-2"}}
	]`)

	collabs := webApp(t, env).GetCollaborators()
	require.NoError(t, collabs.Error)
	require.Len(t, collabs.Data, 2)
	dev := collabs.Data[0].(*mqlHerokuAppCollaborator)
	assert.Equal(t, "member", dev.Role.Data)
	assert.Equal(t, []any{"view", "deploy"}, dev.Permissions.Data)
	ext := collabs.Data[1].(*mqlHerokuAppCollaborator)
	assert.True(t, ext.Role.IsNull())
	assert.True(t, ext.Federated.Data)
}

func TestAppDomainsAndSniEndpoints(t *testing.T) {
	env := setupTestEnv(t)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#domain-list
	env.serveJSON("GET /apps/app-1/domains", `[
	 {"acm_status":null,"acm_status_reason":null,"app":{"id":"app-1","name":"web"},"cname":null,
	  "created_at":"2012-01-01T12:00:00Z","hostname":"web.herokuapp.com","id":"d-0","kind":"heroku",
	  "updated_at":"2012-01-01T12:00:00Z","status":"none","sni_endpoint":null},
	 {"acm_status":"cert issued","acm_status_reason":null,"app":{"id":"app-1","name":"web"},
	  "cname":"example-1234.herokudns.com","created_at":"2012-01-01T12:00:00Z","hostname":"www.example.com",
	  "id":"d-1","kind":"custom","updated_at":"2012-01-01T12:00:00Z","status":"succeeded",
	  "sni_endpoint":{"id":"sni-1","name":"tokyo-1050"}}
	]`)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#sni-endpoint-list
	env.serveJSON("GET /apps/app-1/sni-endpoints", `[
	 {"certificate_chain":"-----BEGIN CERTIFICATE----- ...","created_at":"2012-01-01T12:00:00Z","id":"sni-1",
	  "name":"tokyo-1050","updated_at":"2012-01-01T12:00:00Z","display_name":"example",
	  "domains":["d-1"],"app":{"id":"app-1","name":"web"},
	  "ssl_cert":{"ca_signed?":true,"cert_domains":["www.example.com"],"expires_at":"2027-01-01T12:00:00Z",
	   "issuer":"/C=US/O=Let's Encrypt/CN=R11","self_signed?":false,"starts_at":"2026-10-01T12:00:00Z",
	   "subject":"/CN=www.example.com","id":"cert-1"}}
	]`)

	app := webApp(t, env)
	domains := app.GetDomains()
	require.NoError(t, domains.Error)
	require.Len(t, domains.Data, 2)

	herokuDomain := domains.Data[0].(*mqlHerokuDomain)
	assert.True(t, herokuDomain.Cname.IsNull())
	noEndpoint := herokuDomain.GetSniEndpoint()
	require.NoError(t, noEndpoint.Error)
	assert.True(t, noEndpoint.IsNull())

	custom := domains.Data[1].(*mqlHerokuDomain)
	assert.Equal(t, "cert issued", custom.AcmStatus.Data)
	endpoint := custom.GetSniEndpoint()
	require.NoError(t, endpoint.Error)
	assert.Equal(t, "tokyo-1050", endpoint.Data.Name.Data)
	assert.True(t, endpoint.Data.CertificateCaSigned.Data)
	assert.False(t, endpoint.Data.CertificateSelfSigned.Data)
	assert.Equal(t, "/C=US/O=Let's Encrypt/CN=R11", endpoint.Data.CertificateIssuer.Data)
	assert.Equal(t, 2027, endpoint.Data.CertificateExpiresAt.Data.Year())
	assert.Equal(t, []any{"www.example.com"}, endpoint.Data.CertificateDomains.Data)

	served := endpoint.Data.GetDomains()
	require.NoError(t, served.Error)
	require.Len(t, served.Data, 1)
	assert.Same(t, custom, served.Data[0])
}

func TestAppAddonsFormationsDynosDrains(t *testing.T) {
	env := setupTestEnv(t)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#add-on-list
	// addon-2 is billed to app-2 and attached to app-1 as well.
	env.serveJSON("GET /addons", `[
	 {"actions":[],"addon_service":{"id":"svc-1","name":"heroku-postgresql"},"app":{"id":"app-1","name":"web"},
	  "billed_price":{"cents":500,"contract":false,"unit":"month"},"billing_entity":{"id":"app-1","name":"web","type":"app"},
	  "config_vars":["DATABASE_URL"],"created_at":"2012-01-01T12:00:00Z","id":"addon-1","name":"postgresql-curved-1234",
	  "plan":{"id":"plan-1","name":"heroku-postgresql:essential-0"},"provider_id":"abcd1234","provision_message":"",
	  "state":"provisioned","updated_at":"2012-01-01T12:00:00Z","web_url":"https://postgres.heroku.com/databases/x"},
	 {"actions":[],"addon_service":{"id":"svc-2","name":"heroku-redis"},"app":{"id":"app-2","name":"hobby"},
	  "billing_entity":{"id":"app-2","name":"hobby","type":"app"},
	  "config_vars":["REDIS_URL"],"created_at":"2012-01-01T12:00:00Z","id":"addon-2","name":"redis-shiny-5678",
	  "plan":{"id":"plan-2","name":"heroku-redis:mini"},"provider_id":"efgh5678",
	  "state":"provisioned","updated_at":"2012-01-01T12:00:00Z"}
	]`)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#add-on-attachment-list
	env.serveJSON("GET /addon-attachments", `[
	 {"addon":{"app":{"id":"app-1","name":"web"},"id":"addon-1","name":"postgresql-curved-1234"},
	  "app":{"id":"app-1","name":"web"},"created_at":"2012-01-01T12:00:00Z","id":"att-1","name":"DATABASE","updated_at":"2012-01-01T12:00:00Z"},
	 {"addon":{"app":{"id":"app-2","name":"hobby"},"id":"addon-2","name":"redis-shiny-5678"},
	  "app":{"id":"app-2","name":"hobby"},"created_at":"2012-01-01T12:00:00Z","id":"att-2","name":"REDIS","updated_at":"2012-01-01T12:00:00Z"},
	 {"addon":{"app":{"id":"app-2","name":"hobby"},"id":"addon-2","name":"redis-shiny-5678"},
	  "app":{"id":"app-1","name":"web"},"created_at":"2012-01-01T12:00:00Z","id":"att-3","name":"SHARED_REDIS","updated_at":"2012-01-01T12:00:00Z"}
	]`)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#formation-list
	env.serveJSON("GET /apps/app-1/formation", `[
	 {"app":{"id":"app-1","name":"web"},"command":"bundle exec rails server -p $PORT","created_at":"2012-01-01T12:00:00Z",
	  "id":"f-1","quantity":2,"size":"standard-1X","dyno_size":{"id":"ds-1","name":"Standard-2X"},"type":"web","updated_at":"2012-01-01T12:00:00Z"},
	 {"app":{"id":"app-1","name":"web"},"command":"bin/worker","created_at":"2012-01-01T12:00:00Z",
	  "id":"f-2","quantity":0,"size":"basic","dyno_size":{"id":"","name":""},"type":"worker","updated_at":"2012-01-01T12:00:00Z"}
	]`)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#dyno-list
	env.serveJSON("GET /apps/app-1/dynos", `[
	 {"attach_url":null,"command":"bundle exec rails server -p $PORT","created_at":"2012-01-01T12:00:00Z","id":"dyno-1",
	  "name":"web.1","release":{"id":"rel-1","version":11},"app":{"id":"app-1","name":"web"},"size":"standard-2X",
	  "state":"up","type":"web","updated_at":"2012-01-01T12:00:00Z"}
	]`)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#log-drain-list
	env.serveJSON("GET /apps/app-1/log-drains", `[
	 {"addon":{"id":"addon-1","name":"postgresql-curved-1234","app":{"id":"app-1","name":"web"}},"app":{"id":"app-1","name":"web"},
	  "created_at":"2012-01-01T12:00:00Z","id":"drain-1","token":"d.secret-drain-token","updated_at":"2012-01-01T12:00:00Z",
	  "url":"https://user:pass@logs.example.com/ingest?token=abc"},
	 {"addon":null,"app":{"id":"app-1","name":"web"},"created_at":"2012-01-01T12:00:00Z","id":"drain-2",
	  "token":"d.other","updated_at":"2012-01-01T12:00:00Z","url":"syslog://logs.example.net:514"}
	]`)

	app := webApp(t, env)

	addons := app.GetAddons()
	require.NoError(t, addons.Error)
	require.Len(t, addons.Data, 2)
	addon := addons.Data[0].(*mqlHerokuAddon)
	assert.Equal(t, "abcd1234", addon.ExternalId.Data)
	shared := addons.Data[1].(*mqlHerokuAddon)
	assert.Equal(t, "redis-shiny-5678", shared.Name.Data)
	sharedBilled := shared.GetApp()
	require.NoError(t, sharedBilled.Error)
	assert.Equal(t, "app-2", sharedBilled.Data.Id.Data)
	assert.Equal(t, "heroku-postgresql", addon.Service.Data)
	assert.Equal(t, "heroku-postgresql:essential-0", addon.Plan.Data)
	assert.Equal(t, []any{"DATABASE_URL"}, addon.ConfigVarNames.Data)
	billed := addon.GetApp()
	require.NoError(t, billed.Error)
	assert.Same(t, app, billed.Data)

	formations := app.GetFormations()
	require.NoError(t, formations.Error)
	web := formations.Data[0].(*mqlHerokuFormation)
	assert.Equal(t, int64(2), web.Quantity.Data)
	// dyno_size wins over the deprecated size field, which falls back when empty.
	assert.Equal(t, "Standard-2X", web.Size.Data)
	assert.Equal(t, "basic", formations.Data[1].(*mqlHerokuFormation).Size.Data)

	dynos := app.GetDynos()
	require.NoError(t, dynos.Error)
	dyno := dynos.Data[0].(*mqlHerokuDyno)
	assert.Equal(t, "up", dyno.State.Data)
	assert.Equal(t, int64(11), dyno.ReleaseVersion.Data)

	drains := app.GetDrains()
	require.NoError(t, drains.Error)
	d1 := drains.Data[0].(*mqlHerokuDrain)
	assert.Equal(t, "https", d1.UrlScheme.Data)
	assert.Equal(t, "logs.example.com", d1.UrlHost.Data)
	assert.NotContains(t, fmt.Sprintf("%+v", d1), "secret-drain-token")
	assert.NotContains(t, fmt.Sprintf("%+v", d1), "pass")
	drainAddon := d1.GetAddon()
	require.NoError(t, drainAddon.Error)
	assert.Same(t, addon, drainAddon.Data)

	d2 := drains.Data[1].(*mqlHerokuDrain)
	assert.Equal(t, "syslog", d2.UrlScheme.Data)
	noAddon := d2.GetAddon()
	require.NoError(t, noAddon.Error)
	assert.True(t, noAddon.IsNull())
}

// Synthetic: an attachment to an add-on the account-wide list lacks marks the
// app for a per-app read; an add-on attached twice is listed once.
func TestGroupAttachments(t *testing.T) {
	a1 := &mqlHerokuAddon{Id: plugin.TValue[string]{Data: "addon-1"}}
	byID := map[string]*mqlHerokuAddon{"addon-1": a1}
	byApp := map[string][]any{}
	perApp := map[string]bool{}
	att := func(addonID, billingApp, app string) heroku.AddOnAttachment {
		var a heroku.AddOnAttachment
		a.Addon.ID, a.Addon.App.ID, a.App.ID = addonID, billingApp, app
		return a
	}
	groupAttachments(byApp, perApp, byID, []heroku.AddOnAttachment{
		att("addon-1", "app-1", "app-1"), // the billing app's own attachment
		att("addon-1", "app-1", "app-2"),
		att("addon-1", "app-1", "app-2"),
		att("addon-9", "app-x", "app-3"),
	})
	assert.Equal(t, map[string][]any{"app-2": {a1}}, byApp)
	assert.Equal(t, map[string]bool{"app-3": true}, perApp)
}

// Synthetic: an app outside the account's app list reads its add-ons on its
// own.
func TestAppAddonsOutsideTheAppList(t *testing.T) {
	env := setupTestEnv(t)
	env.serveJSON("GET /apps", "[]")
	env.serveJSON("GET /apps/app-9/addons", `[
	 {"addon_service":{"id":"svc-1","name":"heroku-postgresql"},"app":{"id":"app-9","name":"other"},
	  "billing_entity":{"id":"app-9","name":"other","type":"app"},"config_vars":[],"created_at":"2012-01-01T12:00:00Z",
	  "id":"addon-9","name":"postgresql-9","plan":{"id":"plan-1","name":"heroku-postgresql:essential-0"},
	  "provider_id":"","state":"provisioned","updated_at":"2012-01-01T12:00:00Z"}
	]`)
	obj, err := CreateResource(env.Runtime, "heroku.app", map[string]*llx.RawData{
		"__id": llx.StringData("app-9"), "id": llx.StringData("app-9"), "name": llx.StringData("other"),
	})
	require.NoError(t, err)
	addons := obj.(*mqlHerokuApp).GetAddons()
	require.NoError(t, addons.Error)
	require.Len(t, addons.Data, 1)
	assert.True(t, addons.Data[0].(*mqlHerokuAddon).ExternalId.IsNull())
}
