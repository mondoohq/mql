// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAppSecureHeader(t *testing.T) {
	t.Run("reads a header the ingress sets", func(t *testing.T) {
		spec := &godo.AppSpec{Ingress: &godo.AppIngressSpec{
			SecureHeader: &godo.AppSecureHeaderSpec{Key: "X-Frame-Options", Value: "DENY"},
		}}
		key, value, removed := appSecureHeader(spec)
		assert.Equal(t, "X-Frame-Options", key)
		assert.Equal(t, "DENY", value)
		assert.False(t, removed)
	})

	t.Run("reads a header the ingress strips", func(t *testing.T) {
		spec := &godo.AppSpec{Ingress: &godo.AppIngressSpec{
			SecureHeader: &godo.AppSecureHeaderSpec{Key: "X-Powered-By", RemoveHeader: true},
		}}
		key, value, removed := appSecureHeader(spec)
		assert.Equal(t, "X-Powered-By", key)
		assert.Empty(t, value)
		assert.True(t, removed)
	})

	t.Run("is empty with no ingress or no header", func(t *testing.T) {
		for _, spec := range []*godo.AppSpec{nil, {}, {Ingress: &godo.AppIngressSpec{}}} {
			key, value, removed := appSecureHeader(spec)
			assert.Empty(t, key)
			assert.Empty(t, value)
			assert.False(t, removed)
		}
	})
}

func TestAppCorsPolicies(t *testing.T) {
	t.Run("flattens a policy and tags each origin with its match kind", func(t *testing.T) {
		prefix := "/api"
		spec := &godo.AppSpec{Ingress: &godo.AppIngressSpec{Rules: []*godo.AppIngressSpecRule{{
			Match: &godo.AppIngressSpecRuleMatch{Path: &godo.AppIngressSpecRuleStringMatch{Prefix: &prefix}},
			CORS: &godo.AppCORSPolicy{
				AllowOrigins: []*godo.AppStringMatch{
					{Exact: "https://example.com"},
					{Prefix: "https://"},
					{Regex: ".*"},
				},
				AllowMethods:     []string{"GET", "POST"},
				AllowHeaders:     []string{"Authorization"},
				ExposeHeaders:    []string{"X-Request-Id"},
				MaxAge:           "5h30m",
				AllowCredentials: true,
			},
		}}}}

		policies := appCorsPolicies(spec)
		require.Len(t, policies, 1)

		p, ok := policies[0].(map[string]any)
		require.True(t, ok)
		assert.Equal(t, "/api", p["path"])
		assert.Equal(t, []any{"exact:https://example.com", "prefix:https://", "regex:.*"}, p["allowOrigins"])
		assert.Equal(t, []any{"GET", "POST"}, p["allowMethods"])
		assert.Equal(t, []any{"Authorization"}, p["allowHeaders"])
		assert.Equal(t, []any{"X-Request-Id"}, p["exposeHeaders"])
		assert.Equal(t, "5h30m", p["maxAge"])
		assert.Equal(t, true, p["allowCredentials"])
	})

	t.Run("skips rules without a CORS policy", func(t *testing.T) {
		spec := &godo.AppSpec{Ingress: &godo.AppIngressSpec{Rules: []*godo.AppIngressSpecRule{
			nil,
			{Match: &godo.AppIngressSpecRuleMatch{}},
		}}}
		assert.Empty(t, appCorsPolicies(spec))
	})

	t.Run("is empty with no ingress", func(t *testing.T) {
		assert.Empty(t, appCorsPolicies(nil))
		assert.Empty(t, appCorsPolicies(&godo.AppSpec{}))
	})
}

func TestAppEnvVars(t *testing.T) {
	t.Run("collects app-level and component variables without values", func(t *testing.T) {
		spec := &godo.AppSpec{
			Envs: []*godo.AppVariableDefinition{
				{Key: "SHARED", Value: "plaintext", Scope: "RUN_TIME", Type: "GENERAL"},
			},
			Services: []*godo.AppServiceSpec{{
				Name: "api",
				Envs: []*godo.AppVariableDefinition{
					{Key: "DB_PASSWORD", Value: "encrypted", Scope: "RUN_TIME", Type: "SECRET"},
				},
			}},
		}

		vars := appEnvVars(spec)
		require.Len(t, vars, 2)

		// An empty component name marks a variable shared by the whole app.
		assert.Equal(t, map[string]any{
			"component": "", "key": "SHARED", "scope": "RUN_TIME", "type": "GENERAL",
		}, vars[0])
		assert.Equal(t, map[string]any{
			"component": "api", "key": "DB_PASSWORD", "scope": "RUN_TIME", "type": "SECRET",
		}, vars[1])

		// Values must never be reported.
		for _, v := range vars {
			entry, ok := v.(map[string]any)
			require.True(t, ok)
			assert.NotContains(t, entry, "value")
		}
	})

	t.Run("skips nil definitions", func(t *testing.T) {
		spec := &godo.AppSpec{Envs: []*godo.AppVariableDefinition{nil, {Key: "K"}}}
		assert.Len(t, appEnvVars(spec), 1)
	})

	t.Run("is empty with no spec", func(t *testing.T) {
		assert.Empty(t, appEnvVars(nil))
	})
}

// TestAppComponentEnvsCoverage guards componentEnvs against SDK drift. It walks
// every component type ForEachAppComponentSpec visits and asserts that any type
// declaring an Envs field is one componentEnvs actually handles, so a new
// component type in a future godo release fails here rather than silently
// dropping that component's environment variables.
func TestAppComponentEnvsCoverage(t *testing.T) {
	spec := &godo.AppSpec{
		Services:    []*godo.AppServiceSpec{{Name: "svc"}},
		Workers:     []*godo.AppWorkerSpec{{Name: "worker"}},
		Jobs:        []*godo.AppJobSpec{{Name: "job"}},
		StaticSites: []*godo.AppStaticSiteSpec{{Name: "site"}},
		Functions:   []*godo.AppFunctionsSpec{{Name: "fn"}},
		Databases:   []*godo.AppDatabaseSpec{{Name: "db"}},
	}

	visited := 0
	err := spec.ForEachAppComponentSpec(func(c godo.AppComponentSpec) error {
		visited++
		field := reflect.ValueOf(c).Elem().FieldByName("Envs")
		if !field.IsValid() {
			// This component type declares no environment variables.
			assert.Nil(t, componentEnvs(c), "componentEnvs returned vars for %T, which has no Envs field", c)
			return nil
		}

		field.Set(reflect.ValueOf([]*godo.AppVariableDefinition{{Key: "PROBE"}}))
		assert.Len(t, componentEnvs(c), 1, "componentEnvs does not handle %T, so its env vars are dropped", c)
		return nil
	})

	require.NoError(t, err)
	assert.Equal(t, 6, visited, "godo changed the set of app component types; revisit componentEnvs")
}

func TestLoadBalancerHealthProbeArgs(t *testing.T) {
	// Measured: regional HTTP load balancer, DigitalOcean API, 2026-12-10.
	raw := `{"protocol":"http","port":80,"path":"/","check_interval_seconds":10,"response_timeout_seconds":5,"healthy_threshold":5,"unhealthy_threshold":3}`
	var hc godo.HealthCheck
	require.NoError(t, json.Unmarshal([]byte(raw), &hc))

	args, err := loadBalancerHealthProbeArgs("lb-1", &hc)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.loadBalancer.healthProbe/lb-1", args["__id"].Value)
	assert.Equal(t, "http", args["protocol"].Value)
	assert.Equal(t, int64(80), args["port"].Value)
	assert.Equal(t, "/", args["path"].Value)
	assert.Equal(t, int64(10), args["checkIntervalSeconds"].Value)
	assert.Equal(t, int64(5), args["responseTimeoutSeconds"].Value)
	assert.Equal(t, int64(5), args["healthyThreshold"].Value)
	assert.Equal(t, int64(3), args["unhealthyThreshold"].Value)
	assert.Nil(t, args["proxyProtocol"].Value, "the API omitted proxy_protocol")

	// Synthetic: a TCP probe with the PROXY protocol on; no target showed this.
	raw = `{"protocol":"tcp","port":443,"proxy_protocol":true}`
	hc = godo.HealthCheck{}
	require.NoError(t, json.Unmarshal([]byte(raw), &hc))
	args, err = loadBalancerHealthProbeArgs("lb-1", &hc)
	require.NoError(t, err)
	assert.Nil(t, args["path"].Value)
	assert.Nil(t, args["checkIntervalSeconds"].Value)
	assert.Equal(t, true, args["proxyProtocol"].Value)
}

func TestLoadBalancerSessionAffinityArgs(t *testing.T) {
	// Measured: regional load balancer without sticky sessions, DigitalOcean API, 2026-12-10.
	var ss godo.StickySessions
	require.NoError(t, json.Unmarshal([]byte(`{"type":"none"}`), &ss))
	args, err := loadBalancerSessionAffinityArgs("lb-1", &ss)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.loadBalancer.sessionAffinity/lb-1", args["__id"].Value)
	assert.Equal(t, "none", args["type"].Value)
	assert.Nil(t, args["cookieName"].Value)
	assert.Nil(t, args["cookieTtlSeconds"].Value)

	// Synthetic: cookie affinity; no target showed this.
	ss = godo.StickySessions{}
	require.NoError(t, json.Unmarshal([]byte(`{"type":"cookies","cookie_name":"DO-LB","cookie_ttl_seconds":300}`), &ss))
	args, err = loadBalancerSessionAffinityArgs("lb-1", &ss)
	require.NoError(t, err)
	assert.Equal(t, "cookies", args["type"].Value)
	assert.Equal(t, "DO-LB", args["cookieName"].Value)
	assert.Equal(t, int64(300), args["cookieTtlSeconds"].Value)
}

func TestLoadBalancerGlobalSettingsArgs(t *testing.T) {
	// Synthetic: a global load balancer with CDN and region priorities, in
	// the API shape; the live account has only a regional load balancer.
	raw := `{"target_protocol":"https","target_port":443,"cdn":{"is_enabled":true},"region_priorities":{"nyc1":1,"fra1":2},"failover_threshold":50}`
	var g godo.GLBSettings
	require.NoError(t, json.Unmarshal([]byte(raw), &g))

	args, err := loadBalancerGlobalSettingsArgs("lb-1", &g)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.loadBalancer.globalSettings/lb-1", args["__id"].Value)
	assert.Equal(t, "https", args["targetProtocol"].Value)
	assert.Equal(t, int64(443), args["targetPort"].Value)
	assert.Equal(t, true, args["cdnEnabled"].Value)
	assert.Equal(t, map[string]any{"nyc1": int64(1), "fra1": int64(2)}, args["regionPriorities"].Value)
	assert.Equal(t, int64(50), args["failoverThreshold"].Value)

	// Synthetic: no CDN block and no failover threshold read null.
	g = godo.GLBSettings{}
	require.NoError(t, json.Unmarshal([]byte(`{"target_protocol":"http","target_port":80,"cdn":null}`), &g))
	args, err = loadBalancerGlobalSettingsArgs("lb-1", &g)
	require.NoError(t, err)
	assert.Nil(t, args["cdnEnabled"].Value)
	assert.Nil(t, args["failoverThreshold"].Value)
	assert.Equal(t, map[string]any{}, args["regionPriorities"].Value)
}

func TestLoadBalancerDomainArgs(t *testing.T) {
	// Synthetic: a managed domain whose certificate failed validation; the
	// live account has no global load balancer.
	raw := `{"name":"app.example.com","is_managed":true,"certificate_id":"11111111-2222-4333-8444-555555555555","status":"ERROR","verification_error_reasons":["dns"],"ssl_validation_error_reasons":["caa"]}`
	var d godo.LBDomain
	require.NoError(t, json.Unmarshal([]byte(raw), &d))

	args, err := loadBalancerDomainArgs("lb-1", &d)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.loadBalancer.domain/lb-1/app.example.com", args["__id"].Value)
	assert.Equal(t, "app.example.com", args["name"].Value)
	assert.Equal(t, true, args["isManaged"].Value)
	assert.Equal(t, "ERROR", args["status"].Value)
	assert.Equal(t, []any{"dns"}, args["verificationErrorReasons"].Value)
	assert.Equal(t, []any{"caa"}, args["sslValidationErrorReasons"].Value)

	d = godo.LBDomain{}
	require.NoError(t, json.Unmarshal([]byte(`{"name":"b.example.com","is_managed":false}`), &d))
	args, err = loadBalancerDomainArgs("lb-1", &d)
	require.NoError(t, err)
	assert.Nil(t, args["status"].Value)
	assert.Equal(t, []any{}, args["verificationErrorReasons"].Value)
}
