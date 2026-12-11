// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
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

// agentLifecycleState holds the lifecycle policy fields of one agent identity.
type agentLifecycleState struct {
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
	return agentLifecycleState{
		complianceState:     enumPtrString(a.GetLifecyclePolicyComplianceState()),
		reason:              a.GetLifecyclePolicyComplianceStateReason(),
		lastModified:        graphTimePtr(a.GetLifecyclePolicyComplianceStateLastModifiedDateTime()),
		disablementDateTime: graphTimePtr(a.GetLifecyclePolicyNonComplianceDisablementDateTime()),
	}, true
}

// agentLifecycle returns the lifecycle policy fields of the service principal.
// Only agent identities carry them, so a plain service principal costs no
// request and reads null. The agent identities of one listing are read
// together in a batched request, since the tenant listing selects base
// service principal properties only.
func (a *mqlMicrosoftServiceprincipal) agentLifecycle() (*agentLifecycleState, error) {
	if !a.isAgentIdentity {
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

// loadAgentIdentityLifecycles reads the lifecycle fields of the given agent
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
// batched Graph request and keeps the lifecycle fields of those Graph returns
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
	return data, errs, nil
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
