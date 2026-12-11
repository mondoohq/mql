// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
)

func TestEndpointWithoutCredentials(t *testing.T) {
	// Synthetic: endpoint URLs as a caller could register them.
	assert.Equal(t, "https://otel.example.com/otlp", endpointWithoutCredentials("https://user:secret@otel.example.com/otlp?token=abc#x"))
	assert.Equal(t, "https://otel.example.com:4318", endpointWithoutCredentials("https://otel.example.com:4318"))
	assert.Equal(t, "", endpointWithoutCredentials(""))
	// Synthetic: a value that is not an absolute URL is withheld.
	assert.Equal(t, "<redacted>", endpointWithoutCredentials("otel.example.com/otlp?token=abc"))
	assert.Equal(t, "<redacted>", endpointWithoutCredentials("https://h.example.com/%zz"))
}

func TestTelemetryDestinationArgsDisabled(t *testing.T) {
	// Synthetic: shaped like the telemetry destination object in the
	// Telemetry Destinations API reference.
	d := decodeAPI[anthropic.BetaTelemetryDestination](t, `{
		"id": "tdst_01",
		"type": "telemetry_destination",
		"display_name": "Honeycomb",
		"endpoint_url": "https://api.honeycomb.example.com?key=abc",
		"header_names": ["x-honeycomb-team"],
		"state": {"type": "disabled", "reason": {"type": "redirect"}},
		"traces": {"enabled": true, "content_mode": "content", "endpoint_url": "https://u:p@traces.example.com/v1/traces", "max_content_bytes": 4096},
		"workspaces": {"type": "exclude"},
		"delivery_health": {"last_error": "redirect (status 301)", "last_error_at": "2026-12-01T00:00:00Z", "last_success_at": null,
			"traces": {"last_error": "redirect (status 301)", "last_error_at": "2026-12-01T00:00:00Z", "last_success_at": null}},
		"created_at": "2026-11-01T00:00:00Z",
		"updated_at": "2026-11-02T00:00:00Z"
	}`)
	args := telemetryDestinationArgs(d)

	assert.Equal(t, "https://api.honeycomb.example.com", args["endpointUrl"].Value)
	assert.Equal(t, []any{"x-honeycomb-team"}, args["headerNames"].Value)
	assert.Equal(t, "disabled", args["state"].Value)
	assert.Equal(t, "redirect", args["disabledReason"].Value)
	assert.Equal(t, true, args["tracesEnabled"].Value)
	assert.Equal(t, "content", args["tracesContentMode"].Value)
	assert.Equal(t, "https://traces.example.com/v1/traces", args["tracesEndpointUrl"].Value)
	assert.Equal(t, int64(4096), args["maxContentBytes"].Value)
	assert.Equal(t, "exclude", args["workspaceScope"].Value)
	assert.Equal(t, "redirect (status 301)", args["lastError"].Value)
	assert.Equal(t, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC), args["lastErrorAt"].Value.(*time.Time).UTC())
	assert.Nil(t, args["lastSuccessAt"].Value)
}

func TestTelemetryDestinationArgsEnabledDefaults(t *testing.T) {
	// Synthetic: an enabled destination with no traces URL, no content cap,
	// no name and no delivery yet.
	d := decodeAPI[anthropic.BetaTelemetryDestination](t, `{
		"id": "tdst_02",
		"display_name": null,
		"endpoint_url": "https://otel.example.com",
		"header_names": [],
		"state": {"type": "enabled"},
		"traces": {"enabled": false, "content_mode": "metadata_only", "endpoint_url": null, "max_content_bytes": null},
		"workspaces": {"type": "all"},
		"delivery_health": {"last_error": null, "last_error_at": null, "last_success_at": null,
			"traces": {"last_error": null, "last_error_at": null, "last_success_at": null}}
	}`)
	args := telemetryDestinationArgs(d)

	assert.Nil(t, args["displayName"].Value)
	assert.Nil(t, args["disabledReason"].Value)
	assert.Nil(t, args["tracesEndpointUrl"].Value)
	assert.Nil(t, args["maxContentBytes"].Value)
	assert.Equal(t, false, args["tracesEnabled"].Value)
	assert.Nil(t, args["lastError"].Value)
	assert.Nil(t, args["lastErrorAt"].Value)
	assert.Nil(t, args["tracesLastError"].Value)
	assert.Nil(t, args["tracesLastSuccessAt"].Value)
}

func TestTelemetryDestinationArgsTracesDeliveryHealth(t *testing.T) {
	// Synthetic: delivery results under delivery_health.traces, without the
	// deprecated top-level copy, as the v2.21.0 SDK describes them; no target
	// showed this.
	d := decodeAPI[anthropic.BetaTelemetryDestination](t, `{
		"id": "tdst_03",
		"state": {"type": "enabled"},
		"traces": {"enabled": true, "content_mode": "metadata_only"},
		"workspaces": {"type": "all"},
		"delivery_health": {
			"traces": {"last_error": "TLS failure", "last_error_at": "2026-12-03T00:00:00Z", "last_success_at": "2026-12-04T00:00:00Z"}
		}
	}`)
	args := telemetryDestinationArgs(d)

	assert.Equal(t, "TLS failure", args["tracesLastError"].Value)
	assert.Equal(t, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), args["tracesLastErrorAt"].Value.(*time.Time).UTC())
	assert.Equal(t, time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC), args["tracesLastSuccessAt"].Value.(*time.Time).UTC())
	// The deprecated fields keep their values when the top-level copy is gone.
	assert.Equal(t, "TLS failure", args["lastError"].Value)
	assert.Equal(t, time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC), args["lastErrorAt"].Value.(*time.Time).UTC())
	assert.Equal(t, time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC), args["lastSuccessAt"].Value.(*time.Time).UTC())
}

func TestCoveredWorkspaces(t *testing.T) {
	ws := func(id string) *mqlClaudeOrganizationWorkspace {
		w := &mqlClaudeOrganizationWorkspace{}
		w.Id.Data = id
		return w
	}
	a, b, c := ws("wrkspc_a"), ws("wrkspc_b"), ws("wrkspc_c")
	all := []any{a, b, c}

	// Synthetic: include keeps the listed ones; exclude keeps the rest; an
	// unknown listed id is ignored.
	assert.Equal(t, []any{a, c}, coveredWorkspaces(all, "include", []string{"wrkspc_a", "wrkspc_c", "wrkspc_gone"}))
	assert.Equal(t, []any{b}, coveredWorkspaces(all, "exclude", []string{"wrkspc_a", "wrkspc_c"}))
	assert.Equal(t, []any{}, coveredWorkspaces(all, "include", nil))
	assert.Equal(t, all, coveredWorkspaces(all, "exclude", nil))
}
