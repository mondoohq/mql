// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"strings"
	"time"

	abstractions "github.com/microsoft/kiota-abstractions-go"
	msgraphsdkgo "github.com/microsoftgraph/msgraph-sdk-go"
	"github.com/microsoftgraph/msgraph-sdk-go/models"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ms365/connection"
)

// agentIdentityLifecycle is the lifecycle policy state that agent identities
// and agent identity blueprint principals carry on top of a service principal.
type agentIdentityLifecycle interface {
	GetLifecyclePolicyComplianceState() *models.LifecyclePolicyComplianceState
	GetLifecyclePolicyComplianceStateReason() *string
	GetLifecyclePolicyComplianceStateLastModifiedDateTime() *time.Time
	GetLifecyclePolicyNonComplianceDisablementDateTime() *time.Time
}

// isAgentIdentityPrincipal reports whether Graph returned the service
// principal as one of the agent identity types, which it does through the
// @odata.type of the entry even when the listing selects only base properties.
func isAgentIdentityPrincipal(sp models.ServicePrincipalable) bool {
	_, ok := sp.(agentIdentityLifecycle)
	return ok
}

// isAgentIdentity reports whether Graph returned the service principal as an
// agent identity. A blueprint principal is not one: it is the template agent
// identities are created from.
func isAgentIdentity(sp models.ServicePrincipalable) bool {
	_, ok := sp.(models.AgentIdentityable)
	return ok
}

// agentLifecycleState holds the fields of one agent identity or agent identity
// blueprint principal that a plain service principal does not have.
type agentLifecycleState struct {
	// blueprintAppID is the application ID, not the object ID, of the
	// blueprint. Nil for a blueprint principal, as is createdAt.
	blueprintAppID      *string
	createdAt           *time.Time
	complianceState     *string
	reason              *string
	lastModified        *time.Time
	disablementDateTime *time.Time
}

func newAgentLifecycleState(sp models.ServicePrincipalable) (agentLifecycleState, bool) {
	a, ok := sp.(agentIdentityLifecycle)
	if !ok {
		return agentLifecycleState{}, false
	}
	st := agentLifecycleState{
		complianceState:     enumPtrString(a.GetLifecyclePolicyComplianceState()),
		reason:              a.GetLifecyclePolicyComplianceStateReason(),
		lastModified:        graphTimePtr(a.GetLifecyclePolicyComplianceStateLastModifiedDateTime()),
		disablementDateTime: graphTimePtr(a.GetLifecyclePolicyNonComplianceDisablementDateTime()),
	}
	if agent, ok := sp.(models.AgentIdentityable); ok {
		st.blueprintAppID = agent.GetAgentIdentityBlueprintId()
		st.createdAt = graphTimePtr(agent.GetCreatedDateTime())
	}
	return st, true
}

// agentLifecycle returns the agent fields of the service principal.
// Only agent identities carry them, so a plain service principal costs no
// request and reads null. The agent identities of one listing are read
// together in a batched request, since the tenant listing selects base
// service principal properties only.
func (a *mqlMicrosoftServiceprincipal) agentLifecycle() (*agentLifecycleState, error) {
	if !a.isAgentPrincipal {
		return nil, nil
	}
	ms, err := a.microsoftParent()
	if err != nil {
		return nil, err
	}
	v, err := ms.spBatches.agentLifecycle.resolve(a.Id.Data, a.agentPeerIDs, ms.loadAgentIdentityLifecycles)
	if err != nil || v == nil {
		return nil, err
	}
	st := v.(agentLifecycleState)
	return &st, nil
}

// loadAgentIdentityLifecycles reads the agent fields of the given agent
// identities from one batched Graph request.
func (m *mqlMicrosoft) loadAgentIdentityLifecycles(ids []string) (map[string]any, map[string]error, error) {
	conn := m.MqlRuntime.Connection.(*connection.Ms365Connection)
	graphClient, err := conn.GraphClient()
	if err != nil {
		return nil, nil, err
	}
	return fetchAgentIdentityLifecycles(context.Background(), graphClient, ids)
}

// fetchAgentIdentityLifecycles reads the given service principals in one
// batched Graph request and keeps the agent fields of those Graph returns
// as an agent identity type. A principal deleted since the listing answers
// 404 and is in neither result.
func fetchAgentIdentityLifecycles(ctx context.Context, graphClient *msgraphsdkgo.GraphServiceClient, ids []string) (map[string]any, map[string]error, error) {
	build := func(id string) (*abstractions.RequestInformation, error) {
		return graphClient.ServicePrincipals().ByServicePrincipalId(id).ToGetRequestInformation(ctx, nil)
	}
	data := make(map[string]any, len(ids))
	errs, statuses, err := batchEach(ctx, graphClient.GetAdapter(), ids, build, models.CreateServicePrincipalFromDiscriminatorValue,
		func(id string, sp models.ServicePrincipalable) error {
			if st, ok := newAgentLifecycleState(sp); ok {
				data[id] = st
			}
			return nil
		})
	if err != nil {
		return nil, nil, err
	}
	for id, code := range statuses {
		if code == http.StatusNotFound {
			delete(errs, id)
			delete(data, id)
		}
	}
	classifyBatchErrors(errs, statuses, "Application.Read.All")
	return data, errs, nil
}

func (a *mqlMicrosoftServiceprincipal) agentIdentityCreatedAt() (*time.Time, error) {
	st, err := a.agentLifecycle()
	if err != nil {
		return nil, err
	}
	if st == nil || st.createdAt == nil {
		a.AgentIdentityCreatedAt.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return st.createdAt, nil
}

// agentIdentityBlueprint resolves the blueprint's service principal in this
// tenant. The blueprint's application may be registered in another tenant, so
// it is not looked up as an application.
func (a *mqlMicrosoftServiceprincipal) agentIdentityBlueprint() (*mqlMicrosoftServiceprincipal, error) {
	st, err := a.agentLifecycle()
	if err != nil {
		return nil, err
	}
	if st == nil || st.blueprintAppID == nil || *st.blueprintAppID == "" {
		a.AgentIdentityBlueprint.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ms, err := a.microsoftParent()
	if err != nil {
		return nil, err
	}
	sps := ms.GetServiceprincipals()
	if sps.Error != nil {
		return nil, sps.Error
	}
	blueprint := blueprintPrincipal(sps.Data, *st.blueprintAppID)
	if blueprint == nil {
		a.AgentIdentityBlueprint.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return blueprint, nil
}

// blueprintPrincipal returns the service principal of the blueprint with this
// application ID, or nil. An agent identity is never the answer, even if it
// reports its blueprint's application ID as its own.
func blueprintPrincipal(sps []any, appID string) *mqlMicrosoftServiceprincipal {
	return findServicePrincipal(sps, func(sp *mqlMicrosoftServiceprincipal) bool {
		return !sp.IsAgentIdentity.Data && strings.EqualFold(sp.AppId.Data, appID)
	})
}

// findServicePrincipal returns the first service principal that matches, or
// nil.
func findServicePrincipal(sps []any, match func(*mqlMicrosoftServiceprincipal) bool) *mqlMicrosoftServiceprincipal {
	for _, raw := range sps {
		if sp, ok := raw.(*mqlMicrosoftServiceprincipal); ok && match(sp) {
			return sp
		}
	}
	return nil
}

func (a *mqlMicrosoftServiceprincipal) lifecyclePolicyComplianceState() (string, error) {
	st, err := a.agentLifecycle()
	if err != nil {
		return "", err
	}
	if st == nil || st.complianceState == nil {
		a.LifecyclePolicyComplianceState.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *st.complianceState, nil
}

func (a *mqlMicrosoftServiceprincipal) lifecyclePolicyComplianceStateReason() (string, error) {
	st, err := a.agentLifecycle()
	if err != nil {
		return "", err
	}
	if st == nil || st.reason == nil {
		a.LifecyclePolicyComplianceStateReason.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *st.reason, nil
}

func (a *mqlMicrosoftServiceprincipal) lifecyclePolicyComplianceStateLastModifiedDateTime() (*time.Time, error) {
	st, err := a.agentLifecycle()
	if err != nil {
		return nil, err
	}
	if st == nil || st.lastModified == nil {
		a.LifecyclePolicyComplianceStateLastModifiedDateTime.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return st.lastModified, nil
}

func (a *mqlMicrosoftServiceprincipal) lifecyclePolicyNonComplianceDisablementDateTime() (*time.Time, error) {
	st, err := a.agentLifecycle()
	if err != nil {
		return nil, err
	}
	if st == nil || st.disablementDateTime == nil {
		a.LifecyclePolicyNonComplianceDisablementDateTime.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return st.disablementDateTime, nil
}
