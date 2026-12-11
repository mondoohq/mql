// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestComponentRoutes(t *testing.T) {
	prefix := func(s string) *godo.AppIngressSpecRuleStringMatch {
		return &godo.AppIngressSpecRuleStringMatch{Prefix: &s}
	}
	exact := "/healthz"
	rule := func(component string, path *godo.AppIngressSpecRuleStringMatch) *godo.AppIngressSpecRule {
		return &godo.AppIngressSpecRule{
			Match:     &godo.AppIngressSpecRuleMatch{Path: path},
			Component: &godo.AppIngressSpecRuleRoutingComponent{Name: component},
		}
	}
	// The shape App Platform returns for a deployed app: component routes are
	// moved into the ingress rules and the per-component routes are gone.
	spec := &godo.AppSpec{
		Ingress: &godo.AppIngressSpec{Rules: []*godo.AppIngressSpecRule{
			rule("web", prefix("/api")),
			rule("scaled", prefix("/scaled")),
			rule("web", &godo.AppIngressSpecRuleStringMatch{Exact: &exact}),
			rule("site", prefix("/")),
			nil,
			{Match: &godo.AppIngressSpecRuleMatch{Path: prefix("/redirect")}},
			rule("web", nil),
		}},
	}

	assert.Equal(t, []any{"/api", "/healthz"}, componentRoutes(spec, "web", nil))
	assert.Equal(t, []any{"/"}, componentRoutes(spec, "site", nil))
	assert.Equal(t, []any{}, componentRoutes(spec, "worker", nil))
	assert.Equal(t, []any{}, componentRoutes(spec, "web2", []any{"/legacy"}),
		"ingress rules are authoritative once a spec has them")

	legacy := []any{"/legacy"}
	assert.Equal(t, legacy, componentRoutes(&godo.AppSpec{}, "web", legacy))
	assert.Equal(t, legacy, componentRoutes(nil, "web", legacy))
}

func TestComponentOps(t *testing.T) {
	// Measured: static site of a temporary app, DigitalOcean API, 2026-12-10.
	spec := decodeAppSpec(t, measuredStaticAppSpec)
	ops := componentOps(spec.StaticSites[0])
	assert.Equal(t, "echo build", ops.buildCommand.Value)
	assert.Nil(t, ops.runCommand.Value)
	assert.Nil(t, ops.protocol.Value)
	assert.Nil(t, ops.healthCheckHTTPPath.Value)
	assert.Nil(t, ops.healthCheckPort.Value)
	assert.Nil(t, ops.livenessHealthCheckHTTPPath.Value)
	assert.Nil(t, ops.terminationGracePeriod.Value)
	assert.Nil(t, ops.dockerfilePath.Value)

	// Synthetic: a service with every setting, in the API shape; no target
	// showed a service.
	var svc godo.AppServiceSpec
	require.NoError(t, json.Unmarshal([]byte(`{
	  "name":"api","protocol":"HTTP2","run_command":"./server","build_command":"make","dockerfile_path":"Dockerfile",
	  "health_check":{"http_path":"/healthz","port":8081},
	  "liveness_health_check":{"http_path":"/livez"},
	  "termination":{"grace_period_seconds":45}
	}`), &svc))
	ops = componentOps(&svc)
	assert.Equal(t, "HTTP2", ops.protocol.Value)
	assert.Equal(t, "/healthz", ops.healthCheckHTTPPath.Value)
	assert.Equal(t, int64(8081), ops.healthCheckPort.Value)
	assert.Equal(t, "/livez", ops.livenessHealthCheckHTTPPath.Value)
	assert.Equal(t, int64(45), ops.terminationGracePeriod.Value)
	assert.Equal(t, "./server", ops.runCommand.Value)
	assert.Equal(t, "make", ops.buildCommand.Value)
	assert.Equal(t, "Dockerfile", ops.dockerfilePath.Value)

	// Synthetic: a spec written before http_path replaced path.
	svc = godo.AppServiceSpec{}
	require.NoError(t, json.Unmarshal([]byte(`{"name":"old","health_check":{"path":"/ping"}}`), &svc))
	ops = componentOps(&svc)
	assert.Equal(t, "/ping", ops.healthCheckHTTPPath.Value)
	assert.Nil(t, ops.healthCheckPort.Value)
	assert.Nil(t, ops.protocol.Value)

	// Synthetic: a worker has no HTTP health check or protocol.
	var w godo.AppWorkerSpec
	require.NoError(t, json.Unmarshal([]byte(`{"name":"w","run_command":"./work","termination":{"grace_period_seconds":10}}`), &w))
	ops = componentOps(&w)
	assert.Nil(t, ops.protocol.Value)
	assert.Nil(t, ops.healthCheckHTTPPath.Value)
	assert.Equal(t, "./work", ops.runCommand.Value)
	assert.Equal(t, int64(10), ops.terminationGracePeriod.Value)
}
