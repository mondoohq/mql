// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from the documented GET /services and GET /escalation_policies
// examples.
func TestServices(t *testing.T) {
	r, seen := testRuntime(t, defaultRoutes(t))
	services := r.GetServices()
	require.NoError(t, services.Error)
	require.Len(t, services.Data, 1)

	s := services.Data[0].(*mqlPagerdutyService)
	assert.Equal(t, "PIJ90N7", s.Id.Data)
	assert.Equal(t, "My Application Service", s.Name.Data)
	assert.Equal(t, "active", s.Status.Data)
	assert.True(t, s.Description.IsNull())
	assert.True(t, s.CreatedAt.Data.Equal(time.Date(2015, 11, 6, 16, 12, 51, 0, time.UTC)))
	assert.True(t, s.LastIncidentAt.IsNull())
	assert.Equal(t, int64(14400), s.AutoResolveTimeoutSeconds.Data)
	assert.Equal(t, int64(600), s.AcknowledgementTimeoutSeconds.Data)
	assert.Equal(t, "create_alerts_and_incidents", s.AlertCreation.Data)
	assert.Equal(t, map[string]any{"type": "intelligent"}, s.AlertGroupingParameters.Data)
	assert.True(t, s.AutoPauseNotificationsEnabled.Data)
	assert.Equal(t, int64(300), s.AutoPauseNotificationsTimeoutSeconds.Data)
	assert.Equal(t, "use_support_hours", s.IncidentUrgencyRule.Data.(map[string]any)["type"])
	assert.Equal(t, "America/Lima", s.SupportHours.Data.(map[string]any)["time_zone"])

	teams := s.GetTeams()
	require.NoError(t, teams.Error)
	require.Len(t, teams.Data, 1)

	// the documented service references policy PT20YPA, which the documented
	// policy list does not hold: the accessor is null, not an error
	ep := s.GetEscalationPolicy()
	require.NoError(t, ep.Error)
	assert.Nil(t, ep.Data)

	// integrations are requested inline, so reading them costs no request
	found := false
	for _, req := range *seen {
		if req.URL.Path == "/services" {
			found = true
			assert.Equal(t, []string{"integrations"}, req.URL.Query()["include[]"])
		}
	}
	assert.True(t, found)

	// without include[] honored the integrations are references
	ints := s.GetIntegrations()
	require.NoError(t, ints.Error)
	require.Len(t, ints.Data, 1)
	i := ints.Data[0].(*mqlPagerdutyServiceIntegration)
	assert.Equal(t, "generic_email_inbound_integration", i.Type.Data)
	assert.Equal(t, "Email Integration", i.Name.Data)
	svc := i.GetService()
	require.NoError(t, svc.Error)
	require.NotNil(t, svc.Data)
	assert.Equal(t, "PIJ90N7", svc.Data.Id.Data)
}

// Synthetic: the documented service with its escalation policy id pointed at
// the documented policy, and auto-resolve and acknowledgement timeouts
// disabled (null), as the API reports them.
func TestServiceResolvesEscalationPolicy(t *testing.T) {
	routes := defaultRoutes(t)
	routes["/services"] = []byte(strings.Replace(string(routes["/services"]), `"PT20YPA"`, `"PANZZEQ"`, 1))
	routes["/services"] = []byte(strings.Replace(string(routes["/services"]), `"auto_resolve_timeout": 14400`, `"auto_resolve_timeout": null`, 1))
	routes["/services"] = []byte(strings.Replace(string(routes["/services"]), `"acknowledgement_timeout": 600`, `"acknowledgement_timeout": null`, 1))
	r, _ := testRuntime(t, routes)
	services := r.GetServices()
	require.NoError(t, services.Error)
	s := services.Data[0].(*mqlPagerdutyService)

	assert.True(t, s.AutoResolveTimeoutSeconds.IsNull())
	assert.True(t, s.AcknowledgementTimeoutSeconds.IsNull())

	ep := s.GetEscalationPolicy()
	require.NoError(t, ep.Error)
	require.NotNil(t, ep.Data)
	assert.Equal(t, "Engineering Escalation Policy", ep.Data.Name.Data)
}

// Synthetic: the documented GET /services/{id}/integrations/{id} object, with
// an integration_key added, inlined into the service as include[]=integrations
// returns it. Neither the key nor the integration email may be kept.
func TestIntegrationNeverKeepsRoutingSecrets(t *testing.T) {
	var doc struct {
		Integration map[string]any `json:"integration"`
	}
	require.NoError(t, json.Unmarshal(fixture(t, "integration.json"), &doc))
	doc.Integration["integration_key"] = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	doc.Integration["email_filter_mode"] = "or-rules-email"
	doc.Integration["email_incident_creation"] = "use_rules"
	svc := map[string]any{
		"id": "PQL78HM", "name": "My Email-Based Integration", "status": "active",
		"integrations": []any{doc.Integration},
	}
	body, err := json.Marshal(map[string]any{"services": []any{svc}, "more": false})
	require.NoError(t, err)

	var rec struct {
		Services []serviceRecord `json:"services"`
	}
	require.NoError(t, json.Unmarshal(body, &rec))
	kept, err := json.Marshal(rec)
	require.NoError(t, err)
	assert.NotContains(t, string(kept), "a1b2c3d4e5f60718293a4b5c6d7e8f90")
	assert.NotContains(t, string(kept), "my-email-based-integration@subdomain.pagerduty.com")

	routes := defaultRoutes(t)
	routes["/services"] = body
	r, _ := testRuntime(t, routes)
	services := r.GetServices()
	require.NoError(t, services.Error)
	ints := services.Data[0].(*mqlPagerdutyService).GetIntegrations()
	require.NoError(t, ints.Error)
	require.Len(t, ints.Data, 1)
	i := ints.Data[0].(*mqlPagerdutyServiceIntegration)
	assert.Equal(t, "PE1U9CH", i.Id.Data)
	assert.Equal(t, "Email", i.Name.Data)
	assert.Equal(t, "generic_email_inbound_integration", i.Type.Data)
	assert.Equal(t, "Autotask", i.VendorName.Data)
	assert.Equal(t, "or-rules-email", i.EmailFilterMode.Data)
	assert.Equal(t, "use_rules", i.EmailIncidentCreation.Data)
	assert.True(t, i.CreatedAt.Data.Equal(time.Date(2015, 10, 14, 20, 33, 2, 0, time.UTC)))
}
