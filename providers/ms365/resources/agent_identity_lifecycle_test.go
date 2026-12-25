// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/microsoftgraph/msgraph-sdk-go/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: an agent identity, an agent identity blueprint principal and a
// plain service principal as Graph types them through @odata.type; no target
// showed this. Field names follow the SDK deserializers of agentIdentity and
// agentIdentityBlueprintPrincipal.
const (
	agentIdentityJSON = `{
  "@odata.type": "#microsoft.graph.agentIdentity",
  "id": "sp-agent",
  "agentIdentityBlueprintId": "11111111-aaaa-4aaa-aaaa-aaaaaaaaaaaa",
  "createdDateTime": "2026-11-20T08:30:00Z",
  "lifecyclePolicyComplianceState": "warningNotify",
  "lifecyclePolicyComplianceStateReason": "No sponsor",
  "lifecyclePolicyComplianceStateLastModifiedDateTime": "2026-12-01T10:00:00Z",
  "lifecyclePolicyNonComplianceDisablementDateTime": "2026-12-15T10:00:00Z"
}`
	agentBlueprintPrincipalJSON = `{
  "@odata.type": "#microsoft.graph.agentIdentityBlueprintPrincipal",
  "id": "sp-blueprint",
  "lifecyclePolicyComplianceState": "compliant",
  "lifecyclePolicyNonComplianceDisablementDateTime": "0001-01-01T00:00:00Z"
}`
	plainServicePrincipalJSON = `{"@odata.type": "#microsoft.graph.servicePrincipal", "id": "sp-plain"}`
)

func parseServicePrincipal(t *testing.T, payload string) models.ServicePrincipalable {
	t.Helper()
	return parseGraph(t, payload, models.CreateServicePrincipalFromDiscriminatorValue).(models.ServicePrincipalable)
}

func TestIsAgentIdentityPrincipal(t *testing.T) {
	assert.True(t, isAgentIdentityPrincipal(parseServicePrincipal(t, agentIdentityJSON)))
	assert.True(t, isAgentIdentityPrincipal(parseServicePrincipal(t, agentBlueprintPrincipalJSON)))
	assert.False(t, isAgentIdentityPrincipal(parseServicePrincipal(t, plainServicePrincipalJSON)))
}

func TestIsAgentIdentity(t *testing.T) {
	assert.True(t, isAgentIdentity(parseServicePrincipal(t, agentIdentityJSON)))
	assert.False(t, isAgentIdentity(parseServicePrincipal(t, agentBlueprintPrincipalJSON)), "a blueprint is not an agent identity")
	assert.False(t, isAgentIdentity(parseServicePrincipal(t, plainServicePrincipalJSON)))
}

func TestBlueprintPrincipal(t *testing.T) {
	// Synthetic: an agent identity that reports its blueprint's application ID
	// as its own, listed ahead of the blueprint principal; no target showed this.
	const appID = "11111111-aaaa-4aaa-aaaa-aaaaaaaaaaaa"
	agent := &mqlMicrosoftServiceprincipal{}
	agent.AppId.Data = appID
	agent.IsAgentIdentity.Data = true
	other := &mqlMicrosoftServiceprincipal{}
	other.AppId.Data = "22222222-bbbb-4bbb-bbbb-bbbbbbbbbbbb"
	blueprint := &mqlMicrosoftServiceprincipal{}
	blueprint.AppId.Data = "11111111-AAAA-4AAA-AAAA-AAAAAAAAAAAA"

	assert.Same(t, blueprint, blueprintPrincipal([]any{agent, other, blueprint}, appID))
	assert.Nil(t, blueprintPrincipal([]any{agent, other}, appID))
}

func TestNewAgentLifecycleState(t *testing.T) {
	st, ok := newAgentLifecycleState(parseServicePrincipal(t, agentIdentityJSON))
	require.True(t, ok)
	assert.Equal(t, "warningNotify", *st.complianceState)
	assert.Equal(t, "No sponsor", *st.reason)
	assert.Equal(t, "11111111-aaaa-4aaa-aaaa-aaaaaaaaaaaa", *st.blueprintAppID)
	assert.Equal(t, time.Date(2026, 11, 20, 8, 30, 0, 0, time.UTC), st.createdAt.UTC())
	assert.Equal(t, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC), st.lastModified.UTC())
	assert.Equal(t, time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC), st.disablementDateTime.UTC())

	st, ok = newAgentLifecycleState(parseServicePrincipal(t, agentBlueprintPrincipalJSON))
	require.True(t, ok)
	assert.Equal(t, "compliant", *st.complianceState)
	assert.Nil(t, st.reason)
	assert.Nil(t, st.blueprintAppID)
	assert.Nil(t, st.createdAt)
	assert.Nil(t, st.lastModified)
	assert.Nil(t, st.disablementDateTime, "the year-1 placeholder reads as null")

	_, ok = newAgentLifecycleState(parseServicePrincipal(t, plainServicePrincipalJSON))
	assert.False(t, ok)
}

func TestFetchAgentIdentityLifecycles(t *testing.T) {
	f := newFakeGraph(t, map[string]fakeRoute{
		"/servicePrincipals/sp-agent": {status: http.StatusOK, body: agentIdentityJSON},
		"/servicePrincipals/sp-plain": {status: http.StatusOK, body: plainServicePrincipalJSON},
		// sp-deleted has no route: the fake answers 404
	})
	data, errs, err := fetchAgentIdentityLifecycles(context.Background(), f.client(), []string{"sp-agent", "sp-plain", "sp-deleted"})
	require.NoError(t, err)
	assert.Empty(t, errs, "a deleted principal reads null, not an error")
	require.Contains(t, data, "sp-agent")
	assert.Equal(t, "warningNotify", *data["sp-agent"].(agentLifecycleState).complianceState)
	assert.NotContains(t, data, "sp-plain", "only agent identity types carry lifecycle fields")
	assert.NotContains(t, data, "sp-deleted")
}
