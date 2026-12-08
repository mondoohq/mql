// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func decodeLogExportDestination(t *testing.T, raw string) map[string]any {
	t.Helper()
	var d godo.InsightsLogExportDestination
	require.NoError(t, json.Unmarshal([]byte(raw), &d))
	args, err := logExportDestinationArgs(&d)
	require.NoError(t, err)
	out := map[string]any{}
	for k, v := range args {
		out[k] = v.Value
	}
	return out
}

// Synthetic: a destination in the shape of godo's InsightsLogExportDestination JSON, with a credential in the endpoint URL and a plaintext header value; no live account was checked.
func TestLogExportDestinationArgs(t *testing.T) {
	got := decodeLogExportDestination(t, `{
		"uuid":"dst-1","name":"otel","endpoint":"HTTPS://user:pa55@Collector.example.com:4318/ingest/T0K3N?key=q-secret",
		"headers":[
			{"name":"Authorization","secret":true,"secret_configured":true},
			{"name":"X-Api-Key","value":"plain-secret"},
			{"name":"X-Scope-OrgID","value":"team-a","secret":false}
		],
		"enabled":true,
		"status":{"delivery_status":"DELIVERY_STATUS_ERROR","regions":[{"region":"nyc3","delivery_status":"DELIVERY_STATUS_ERROR"}]},
		"created_at":"2026-11-01T10:00:00Z","updated_at":"2026-11-02T10:00:00Z"
	}`)
	assert.Equal(t, "dst-1", got["id"])
	assert.Equal(t, "otel", got["name"])
	assert.Equal(t, "https", got["endpointScheme"])
	assert.Equal(t, "collector.example.com:4318", got["endpointHost"])
	assert.Equal(t, []any{"Authorization", "X-Api-Key", "X-Scope-OrgID"}, got["headerNames"])
	assert.Equal(t, []any{"Authorization"}, got["secretHeaderNames"])
	assert.Equal(t, true, got["enabled"])
	assert.Equal(t, "DELIVERY_STATUS_ERROR", got["deliveryStatus"])
	assert.Equal(t, time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC), *got["createdAt"].(*time.Time))

	for k, v := range got {
		s := fmt.Sprintf("%v", v)
		for _, secret := range []string{"pa55", "T0K3N", "q-secret", "plain-secret", "team-a", "user"} {
			assert.NotContains(t, s, secret, "field %s leaks %q", k, secret)
		}
	}
}

// Synthetic: a destination with no status block and no headers; no live account was checked.
func TestLogExportDestinationArgsNoStatus(t *testing.T) {
	got := decodeLogExportDestination(t, `{"uuid":"dst-2","name":"off","endpoint":"http://10.0.0.5:4318"}`)
	assert.Nil(t, got["deliveryStatus"])
	assert.Equal(t, false, got["enabled"])
	assert.Equal(t, "http", got["endpointScheme"])
	assert.Equal(t, []any{}, got["headerNames"])
	assert.Equal(t, []any{}, got["secretHeaderNames"])
	assert.Nil(t, got["createdAt"])
}

// Synthetic: endpoint parsing edge cases, including inputs that would surface credential material; no target showed these.
func TestLogExportEndpoint(t *testing.T) {
	cases := []struct {
		name, raw, scheme, host string
	}{
		{"https with path", " https://logs.example.com/v1 ", "https", "logs.example.com"},
		{"http with port", "http://10.0.0.5:4318", "http", "10.0.0.5:4318"},
		{"userinfo dropped", "https://user:pa55@logs.example.com/v1", "https", "logs.example.com"},
		{"query token dropped", "https://logs.example.com/v1?api_key=q-secret", "https", "logs.example.com"},
		// "user:secret@host" parses as scheme "user" with an opaque part.
		{"opaque url", "user:secret@logs.example.com", "", ""},
		{"opaque with known scheme", "https:secret@logs.example.com", "", ""},
		{"unsupported scheme", "grpc://logs.example.com:4317", "", ""},
		{"no host", "https:///v1/logs", "", ""},
		{"no scheme", "logs.example.com/v1", "", ""},
		{"unparseable", "://bad", "", ""},
		{"empty", "", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scheme, host := logExportEndpoint(tc.raw)
			assert.Equal(t, tc.scheme, scheme)
			assert.Equal(t, tc.host, host)
			for _, secret := range []string{"pa55", "q-secret", "secret", "user"} {
				assert.NotContains(t, scheme+host, secret)
			}
		})
	}
}

// Synthetic: a failing region and a healthy one, in the shape of godo's InsightsLogExportRegionStatus JSON; no live account was checked.
func TestLogExportRegionStatusArgs(t *testing.T) {
	var statuses []godo.InsightsLogExportRegionStatus
	require.NoError(t, json.Unmarshal([]byte(`[
		{"region":"nyc3","delivery_status":"DELIVERY_STATUS_ERROR","error":{"code":"ERROR_CODE_AUTHENTICATION_FAILED","http_status":401,"message":"echoed body"},"last_report_at":"2026-11-03T10:00:00Z"},
		{"region":"fra1","delivery_status":"DELIVERY_STATUS_ACTIVE","last_success_at":"2026-11-03T09:00:00Z","last_report_at":"2026-11-03T10:00:00Z"},
		{"region":"sfo3","delivery_status":"DELIVERY_STATUS_ERROR","error":{"code":"ERROR_CODE_CONNECTION_FAILED"}}
	]`), &statuses))

	failing := logExportRegionStatusArgs("dst-1", &statuses[0])
	assert.Equal(t, "dst-1/nyc3", failing["__id"].Value)
	assert.Equal(t, "nyc3", failing["region"].Value)
	assert.Equal(t, "ERROR_CODE_AUTHENTICATION_FAILED", failing["errorCode"].Value)
	assert.Equal(t, int64(401), failing["errorHttpStatus"].Value)
	assert.Nil(t, failing["lastSuccessAt"].Value)
	for _, v := range failing {
		assert.NotContains(t, fmt.Sprintf("%v", v.Value), "echoed body")
	}

	healthy := logExportRegionStatusArgs("dst-1", &statuses[1])
	assert.Equal(t, "DELIVERY_STATUS_ACTIVE", healthy["deliveryStatus"].Value)
	assert.Nil(t, healthy["errorCode"].Value)
	assert.Nil(t, healthy["errorHttpStatus"].Value)
	assert.Equal(t, time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC), *healthy["lastSuccessAt"].Value.(*time.Time))

	// No response arrived, so the HTTP status is null rather than 0.
	noResponse := logExportRegionStatusArgs("dst-1", &statuses[2])
	assert.Equal(t, "ERROR_CODE_CONNECTION_FAILED", noResponse["errorCode"].Value)
	assert.Nil(t, noResponse["errorHttpStatus"].Value)
	assert.Nil(t, noResponse["lastReportAt"].Value)
}

// Synthetic: a policy in the shape of godo's InsightsLogExportPolicy JSON; no live account was checked.
func TestLogExportPolicyArgs(t *testing.T) {
	var p godo.InsightsLogExportPolicy
	require.NoError(t, json.Unmarshal([]byte(`{"uuid":"pol-1","name":"droplets","destination_uuid":"dst-1","resource_urns":["do:droplet:12345","do:dbaas:abc"],"region":"nyc3","enabled":true}`), &p))
	args, err := logExportPolicyArgs(&p)
	require.NoError(t, err)
	assert.Equal(t, "pol-1", args["id"].Value)
	assert.Equal(t, "nyc3", args["region"].Value)
	assert.Equal(t, true, args["enabled"].Value)
	assert.Equal(t, []any{"do:droplet:12345", "do:dbaas:abc"}, args["resourceUrns"].Value)

	// An empty list selects every log of the team in the region.
	var all godo.InsightsLogExportPolicy
	require.NoError(t, json.Unmarshal([]byte(`{"uuid":"pol-2","destination_uuid":"dst-1","region":"fra1"}`), &all))
	args, err = logExportPolicyArgs(&all)
	require.NoError(t, err)
	assert.Equal(t, []any{}, args["resourceUrns"].Value)
}

// Synthetic: the log export lists report their size in a pagination body and set no links; no live account was checked.
func TestListLogExportPoliciesFollowsPages(t *testing.T) {
	var pages []string
	client := newTestGodoClient(t, func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("pagination.page")
		pages = append(pages, page)
		w.Header().Set("Content-Type", "application/json")
		if page == "1" {
			fmt.Fprint(w, `{"policies":[{"uuid":"p1"}],"pagination":{"page":1,"pages":2,"per_page":1,"total":2}}`)
			return
		}
		fmt.Fprint(w, `{"policies":[{"uuid":"p2"}],"pagination":{"page":2,"pages":2,"per_page":1,"total":2}}`)
	})
	policies, err := listLogExportPolicies(context.Background(), client.Insights)
	require.NoError(t, err)
	require.Len(t, policies, 2)
	assert.Equal(t, "p2", policies[1].UUID)
	assert.Equal(t, []string{"1", "2"}, pages)
}

// Synthetic: an endpoint that ignores the page parameter must fail rather than loop; no live account was checked.
func TestListLogExportDestinationsRepeatedPage(t *testing.T) {
	client := newTestGodoClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"destinations":[{"uuid":"d1"}],"pagination":{"page":1,"pages":2,"per_page":1,"total":2}}`)
	})
	_, err := listLogExportDestinations(context.Background(), client.Insights)
	require.Error(t, err)
	assert.True(t, strings.Contains(err.Error(), "repeating"))
}

// Synthetic: a policy resolves its destination from the destination listing, and a deleted one reads null; no live account was checked.
func TestLogExportPolicyDestinationResolves(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/insights/log-export/destinations": {200, `{"destinations":[{"uuid":"dst-1","name":"otel","endpoint":"https://c.example.com"}],"pagination":{"page":1,"pages":1,"total":1}}`},
	})
	p := &mqlDigitaloceanInsightsLogExportPolicy{MqlRuntime: rt}
	p.cacheDestinationID = "dst-1"
	d, err := p.destination()
	require.NoError(t, err)
	require.NotNil(t, d)
	assert.Equal(t, "otel", d.Name.Data)

	gone := &mqlDigitaloceanInsightsLogExportPolicy{MqlRuntime: rt}
	gone.cacheDestinationID = "dst-deleted"
	d, err = gone.destination()
	require.NoError(t, err)
	assert.Nil(t, d)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, gone.Destination.State)
}

// Synthetic: a destination lists only the policies that send to it; no live account was checked.
func TestLogExportDestinationPolicies(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/insights/log-export/policies": {200, `{"policies":[{"uuid":"p1","destination_uuid":"dst-1"},{"uuid":"p2","destination_uuid":"dst-2"},{"uuid":"p3","destination_uuid":"dst-1"}],"pagination":{"page":1,"pages":1,"total":3}}`},
	})
	d := &mqlDigitaloceanInsightsLogExportDestination{MqlRuntime: rt}
	d.Id.Data = "dst-1"
	out, err := d.policies()
	require.NoError(t, err)
	require.Len(t, out, 2)
	assert.Equal(t, "p1", out[0].(*mqlDigitaloceanInsightsLogExportPolicy).Id.Data)
	assert.Equal(t, "p3", out[1].(*mqlDigitaloceanInsightsLogExportPolicy).Id.Data)
}
