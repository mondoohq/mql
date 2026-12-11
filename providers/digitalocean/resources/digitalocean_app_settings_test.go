// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: spec of a temporary static-site app, DigitalOcean API,
// 2026-12-10. The secret ciphertext is replaced.
const measuredStaticAppSpec = `{
  "name": "mql-verify-tmp",
  "region": "nyc",
  "features": ["buildpack-stack=ubuntu-22"],
  "maintenance": {"enabled": true},
  "envs": [
    {"key": "APP_WIDE_FLAG", "scope": "RUN_AND_BUILD_TIME", "value": "on"},
    {"key": "APP_SECRET_TOKEN", "scope": "RUN_TIME", "type": "SECRET", "value": "EV[1:FAKE:FAKE]"}
  ],
  "static_sites": [{
    "name": "web",
    "build_command": "echo build",
    "git": {"branch": "main", "repo_clone_url": "https://github.com/digitalocean/sample-html.git"},
    "envs": [{"key": "SITE_COLOR", "scope": "BUILD_TIME", "value": "blue"}]
  }],
  "ingress": {"rules": [{
    "component": {"name": "web"},
    "match": {"path": {"prefix": "/"}},
    "cors": {
      "allow_credentials": true,
      "allow_headers": ["X-Mql"],
      "allow_methods": ["GET", "POST"],
      "allow_origins": [{"exact": "https://example.com"}, {"regex": "^https://.*\\.example\\.org$"}],
      "expose_headers": ["X-Trace"],
      "max_age": "5h30m"
    }
  }]}
}`

func decodeAppSpec(t *testing.T, raw string) *godo.AppSpec {
	t.Helper()
	var spec godo.AppSpec
	require.NoError(t, json.Unmarshal([]byte(raw), &spec))
	return &spec
}

func TestAppSpecSettings(t *testing.T) {
	st := appSpecSettings(decodeAppSpec(t, measuredStaticAppSpec))
	assert.Equal(t, "", st.egressType)
	assert.True(t, st.maintenanceEnabled)
	assert.False(t, st.maintenanceArchived)
	assert.False(t, st.disableEdgeCache)
	assert.False(t, st.disableEmailObfuscation)
	assert.Equal(t, []any{"buildpack-stack=ubuntu-22"}, st.features)

	// Measured: the same app with the maintenance block removed, 2026-12-10.
	st = appSpecSettings(decodeAppSpec(t, `{"name":"mql-verify-tmp"}`))
	assert.False(t, st.maintenanceEnabled)
	assert.Equal(t, []any{}, st.features)

	// Synthetic: an archived app is in maintenance even when enabled is
	// false; dedicated egress and the edge switches; no target showed these.
	st = appSpecSettings(decodeAppSpec(t, `{"name":"a","maintenance":{"archive":true},"egress":{"type":"DEDICATED_IP"},"disable_edge_cache":true,"disable_email_obfuscation":true}`))
	assert.True(t, st.maintenanceArchived)
	assert.True(t, st.maintenanceEnabled)
	assert.Equal(t, "DEDICATED_IP", st.egressType)
	assert.True(t, st.disableEdgeCache)
	assert.True(t, st.disableEmailObfuscation)

	assert.Equal(t, []any{}, appSpecSettings(nil).features)
}

func TestAppEnvVarArgs(t *testing.T) {
	defs := appEnvVarDefs(decodeAppSpec(t, measuredStaticAppSpec))
	require.Len(t, defs, 3)

	type row struct{ component, key string }
	var got []row
	for _, d := range defs {
		got = append(got, row{d.component, d.def.Key})
	}
	assert.Equal(t, []row{{"", "APP_WIDE_FLAG"}, {"", "APP_SECRET_TOKEN"}, {"web", "SITE_COLOR"}}, got)

	app, err := appEnvVarArgs("app-1", defs[0])
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.app.envVar/app-1/#app/APP_WIDE_FLAG", app["__id"].Value)
	assert.Equal(t, "APP_WIDE_FLAG", app["key"].Value)
	assert.Equal(t, "RUN_AND_BUILD_TIME", app["scope"].Value)
	assert.Nil(t, app["type"].Value, "the API omits the type of a plain-text variable")

	secret, err := appEnvVarArgs("app-1", defs[1])
	require.NoError(t, err)
	assert.Equal(t, "SECRET", secret["type"].Value)
	for k, v := range secret {
		assert.NotContains(t, fmt.Sprint(v.Value), "EV[", "field %s must not carry the value", k)
	}

	site, err := appEnvVarArgs("app-1", defs[2])
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.app.envVar/app-1/web/SITE_COLOR", site["__id"].Value)
	assert.Equal(t, "BUILD_TIME", site["scope"].Value)
	for k, v := range site {
		assert.NotEqual(t, "blue", v.Value, "field %s must not carry the value", k)
	}

	assert.Nil(t, appEnvVarDefs(nil))
}

func TestAppCorsPolicyArgs(t *testing.T) {
	spec := decodeAppSpec(t, measuredStaticAppSpec)
	args, component, err := appCorsPolicyArgs("app-1", 0, spec.Ingress.Rules[0])
	require.NoError(t, err)
	assert.Equal(t, "web", component)
	assert.Equal(t, "digitalocean.app.corsPolicy/app-1/0", args["__id"].Value)
	assert.Equal(t, "/", args["path"].Value)
	assert.Equal(t, []any{"exact:https://example.com", `regex:^https://.*\.example\.org$`}, args["allowOrigins"].Value)
	assert.Equal(t, []any{"GET", "POST"}, args["allowMethods"].Value)
	assert.Equal(t, []any{"X-Mql"}, args["allowHeaders"].Value)
	assert.Equal(t, []any{"X-Trace"}, args["exposeHeaders"].Value)
	assert.Equal(t, "5h30m", args["maxAge"].Value)
	assert.Equal(t, true, args["allowCredentials"].Value)

	// Synthetic: a rule without a path or component, and a prefix origin.
	rule := &godo.AppIngressSpecRule{CORS: &godo.AppCORSPolicy{AllowOrigins: []*godo.AppStringMatch{nil, {Prefix: "https://a."}, {}}}}
	args, component, err = appCorsPolicyArgs("app-1", 1, rule)
	require.NoError(t, err)
	assert.Equal(t, "", component)
	assert.Nil(t, args["path"].Value)
	assert.Nil(t, args["maxAge"].Value)
	assert.Equal(t, []any{"prefix:https://a."}, args["allowOrigins"].Value)
	assert.Equal(t, false, args["allowCredentials"].Value)
}

func TestAppDomainArgs(t *testing.T) {
	// Synthetic: an active custom domain in the API shape; the test app had
	// only its default ingress.
	raw := `{"id":"11111111-2222-4333-8444-555555555555","spec":{"domain":"www.example.com","type":"PRIMARY","wildcard":false,"zone":"example.com","minimum_tls_version":"1.3"},"phase":"ACTIVE","certificate_expires_at":"2027-03-01T00:00:00Z"}`
	var d godo.AppDomain
	require.NoError(t, json.Unmarshal([]byte(raw), &d))

	args, err := appDomainArgs("app-1", &d)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.app.domain/app-1/11111111-2222-4333-8444-555555555555", args["__id"].Value)
	assert.Equal(t, "www.example.com", args["name"].Value)
	assert.Equal(t, "PRIMARY", args["type"].Value)
	assert.Equal(t, false, args["wildcard"].Value)
	assert.Equal(t, "example.com", args["zone"].Value)
	assert.Equal(t, "1.3", args["minimumTlsVersion"].Value)
	assert.Equal(t, "ACTIVE", args["phase"].Value)
	assertRawTime(t, "2027-03-01T00:00:00Z", args["certificateExpiresAt"], "certificateExpiresAt")

	// Synthetic: a domain still pending has no certificate and no spec extras.
	d = godo.AppDomain{}
	require.NoError(t, json.Unmarshal([]byte(`{"id":"d-2","phase":"PENDING"}`), &d))
	args, err = appDomainArgs("app-1", &d)
	require.NoError(t, err)
	assert.Equal(t, "", args["name"].Value)
	assert.Nil(t, args["type"].Value)
	assert.Nil(t, args["minimumTlsVersion"].Value)
	assert.Nil(t, args["certificateExpiresAt"].Value)
}

func TestAppDatabaseComponentArgs(t *testing.T) {
	// Synthetic: one attached cluster and one dev database in the API shape;
	// the test app had no databases.
	spec := decodeAppSpec(t, `{"name":"a","databases":[
	  {"name":"db","engine":"PG","version":"16","production":true,"cluster_name":"prod-pg","db_name":"app","db_user":"app"},
	  {"name":"dev"},
	  {"name":"db2","cluster_name":"prod-pg"}
	]}`)

	args, err := appDatabaseComponentArgs("app-1", spec.Databases[0])
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.app.databaseComponent/app-1/db", args["__id"].Value)
	assert.Equal(t, "db", args["name"].Value)
	assert.Equal(t, "PG", args["engine"].Value)
	assert.Equal(t, "16", args["version"].Value)
	assert.Equal(t, true, args["production"].Value)
	assert.Equal(t, "app", args["dbName"].Value)
	assert.Equal(t, "app", args["dbUser"].Value)

	args, err = appDatabaseComponentArgs("app-1", spec.Databases[1])
	require.NoError(t, err)
	assert.Nil(t, args["engine"].Value, "an unset engine reads null, not UNSET")
	assert.Nil(t, args["version"].Value)
	assert.Equal(t, false, args["production"].Value)

	assert.Equal(t, []string{"prod-pg"}, appDatabaseClusterNames(spec))
	assert.Nil(t, appDatabaseClusterNames(decodeAppSpec(t, measuredStaticAppSpec)))
}

func TestAppComponentHealthArgs(t *testing.T) {
	// Synthetic: one healthy service in the API shape; a static site reports
	// no component health.
	raw := `{"name":"api","cpu_usage_percent":12.5,"memory_usage_percent":40,"replicas_desired":2,"replicas_ready":1,"state":"HEALTHY"}`
	var h godo.ComponentHealth
	require.NoError(t, json.Unmarshal([]byte(raw), &h))

	args, err := appComponentHealthArgs("app-1", &h)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.app.componentHealth/app-1/api", args["__id"].Value)
	assert.Equal(t, "HEALTHY", args["state"].Value)
	assert.Equal(t, 12.5, args["cpuUsagePercent"].Value)
	assert.Equal(t, float64(40), args["memoryUsagePercent"].Value)
	assert.Equal(t, int64(2), args["replicasDesired"].Value)
	assert.Equal(t, int64(1), args["replicasReady"].Value)
}
