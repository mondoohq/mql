// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/url"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// claude.organization.telemetryDestination

type mqlClaudeOrganizationTelemetryDestinationInternal struct {
	cacheWorkspaceScope string
}

func (r *mqlClaudeOrganization) telemetryDestinations() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	destinations, err := collectCursorPages(client.Beta.Organization.TelemetryDestinations.List(
		context.Background(), anthropic.BetaOrganizationTelemetryDestinationListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing telemetry destinations: %w", err), endpointUnavailable)
	}

	res := make([]any, 0, len(destinations))
	for _, d := range destinations {
		mqlDest, err := CreateResource(r.MqlRuntime, "claude.organization.telemetryDestination", telemetryDestinationArgs(d))
		if err != nil {
			return nil, err
		}
		mqlDest.(*mqlClaudeOrganizationTelemetryDestination).cacheWorkspaceScope = d.Workspaces.Type
		res = append(res, mqlDest)
	}
	return res, nil
}

// telemetryDestinationArgs maps a telemetry destination onto resource
// arguments. Endpoint URLs lose their userinfo, query and fragment, which can
// carry a credential; header values are never returned by the API.
func telemetryDestinationArgs(d anthropic.BetaTelemetryDestination) map[string]*llx.RawData {
	headerNames := make([]any, 0, len(d.HeaderNames))
	for _, h := range d.HeaderNames {
		headerNames = append(headerNames, h)
	}

	disabledReason := llx.NilData
	if d.State.Type == "disabled" {
		disabledReason = llx.StringDataPtr(nullableString(d.State.Reason.Type))
	}

	maxContentBytes := llx.NilData
	if d.Traces.JSON.MaxContentBytes.Valid() {
		maxContentBytes = llx.IntData(d.Traces.MaxContentBytes)
	}

	// The top-level delivery results are a deprecated copy of the traces
	// results, so the deprecated fields read the traces results too.
	traces := d.DeliveryHealth.Traces

	return map[string]*llx.RawData{
		"__id":                llx.StringData(d.ID),
		"id":                  llx.StringData(d.ID),
		"displayName":         llx.StringDataPtr(nullableString(d.DisplayName)),
		"endpointUrl":         llx.StringDataPtr(nullableString(endpointWithoutCredentials(d.EndpointURL))),
		"headerNames":         llx.ArrayData(headerNames, types.String),
		"state":               llx.StringDataPtr(nullableString(d.State.Type)),
		"disabledReason":      disabledReason,
		"tracesEnabled":       llx.BoolData(d.Traces.Enabled),
		"tracesContentMode":   llx.StringDataPtr(nullableString(string(d.Traces.ContentMode))),
		"tracesEndpointUrl":   llx.StringDataPtr(nullableString(endpointWithoutCredentials(d.Traces.EndpointURL))),
		"maxContentBytes":     maxContentBytes,
		"workspaceScope":      llx.StringDataPtr(nullableString(d.Workspaces.Type)),
		"lastError":           llx.StringDataPtr(nullableString(traces.LastError)),
		"lastErrorAt":         llx.TimeDataPtr(nullableTime(traces.LastErrorAt)),
		"lastSuccessAt":       llx.TimeDataPtr(nullableTime(traces.LastSuccessAt)),
		"tracesLastError":     llx.StringDataPtr(nullableString(traces.LastError)),
		"tracesLastErrorAt":   llx.TimeDataPtr(nullableTime(traces.LastErrorAt)),
		"tracesLastSuccessAt": llx.TimeDataPtr(nullableTime(traces.LastSuccessAt)),
		"createdAt":           llx.TimeDataPtr(nullableTime(d.CreatedAt)),
		"updatedAt":           llx.TimeDataPtr(nullableTime(d.UpdatedAt)),
	}
}

// endpointWithoutCredentials keeps an endpoint URL's scheme, host and path.
// Userinfo, query and fragment are dropped, since an endpoint registered as
// https://user:secret@host/ or ?token=... would otherwise leak the secret. A
// value that does not parse as an absolute URL is withheld entirely.
func endpointWithoutCredentials(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "<redacted>"
	}
	return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path, RawPath: u.RawPath}).String()
}

func (r *mqlClaudeOrganizationTelemetryDestination) workspaces() ([]any, error) {
	org, err := CreateResource(r.MqlRuntime, "claude.organization", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	allWorkspaces := org.(*mqlClaudeOrganization).GetWorkspaces()
	if allWorkspaces.Error != nil {
		return nil, allWorkspaces.Error
	}
	all := allWorkspaces.Data
	if r.cacheWorkspaceScope == "all" {
		return all, nil
	}

	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	listed, err := collectCursorPages(client.Beta.Organization.TelemetryDestinations.Workspaces.List(
		context.Background(), r.Id.Data, anthropic.BetaOrganizationTelemetryDestinationWorkspaceListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing workspaces of telemetry destination %s: %w", r.Id.Data, err), parentMissing)
	}
	ids := make([]string, 0, len(listed))
	for _, w := range listed {
		ids = append(ids, w.WorkspaceID)
	}
	return coveredWorkspaces(all, r.cacheWorkspaceScope, ids), nil
}

// coveredWorkspaces picks the workspaces a destination covers: the listed
// ones for scope include, every other one for scope exclude. A listed id
// that names no known workspace is skipped.
func coveredWorkspaces(all []any, scope string, listed []string) []any {
	inList := make(map[string]bool, len(listed))
	for _, id := range listed {
		inList[id] = true
	}
	res := []any{}
	for _, w := range all {
		ws, ok := w.(*mqlClaudeOrganizationWorkspace)
		if !ok {
			continue
		}
		in := inList[ws.Id.Data]
		if (scope == "include" && in) || (scope == "exclude" && !in) {
			res = append(res, ws)
		}
	}
	return res
}
