// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// claude.organization.workspace.serviceAccountMember

type mqlClaudeOrganizationWorkspaceServiceAccountMemberInternal struct {
	cacheServiceAccountID string
	cacheWorkspaceID      string
}

func (r *mqlClaudeOrganizationWorkspace) serviceAccounts() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	members, err := collectCursorPages(client.Beta.Organization.Workspaces.ServiceAccounts.List(
		context.Background(), r.Id.Data, anthropic.BetaOrganizationWorkspaceServiceAccountListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing service accounts of workspace %s: %w", r.Id.Data, err), endpointUnavailable)
	}
	return newServiceAccountMembers(r.MqlRuntime, members)
}

func (r *mqlClaudeOrganizationServiceAccount) workspaceMemberships() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	members, err := collectCursorPages(client.Beta.Organization.ServiceAccounts.Workspaces.List(
		context.Background(), r.Id.Data, anthropic.BetaOrganizationServiceAccountWorkspaceListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing workspaces of service account %s: %w", r.Id.Data, err), endpointUnavailable)
	}
	return newServiceAccountMembers(r.MqlRuntime, members)
}

// newServiceAccountMembers creates membership resources. The same membership
// is reached from the workspace and from the service account, and both
// produce the same key, so the two sides share one resource.
func newServiceAccountMembers(runtime *plugin.Runtime, members []anthropic.BetaServiceAccountWorkspaceMember) ([]any, error) {
	res := make([]any, 0, len(members))
	for _, m := range members {
		mqlMember, err := CreateResource(runtime, "claude.organization.workspace.serviceAccountMember", serviceAccountMemberArgs(m))
		if err != nil {
			return nil, err
		}
		ref := mqlMember.(*mqlClaudeOrganizationWorkspaceServiceAccountMember)
		ref.cacheServiceAccountID = m.ServiceAccountID
		ref.cacheWorkspaceID = m.WorkspaceID
		res = append(res, mqlMember)
	}
	return res, nil
}

func serviceAccountMemberArgs(m anthropic.BetaServiceAccountWorkspaceMember) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":             llx.StringData(m.WorkspaceID + "/" + m.ServiceAccountID),
		"workspaceRole":    llx.StringData(string(m.WorkspaceRole)),
		"implicit":         llx.BoolData(m.Implicit),
		"createdByActorId": llx.StringDataPtr(nullableString(m.CreatedByActorID)),
	}
}

func (r *mqlClaudeOrganizationWorkspaceServiceAccountMember) serviceAccount() (*mqlClaudeOrganizationServiceAccount, error) {
	sa, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationServiceAccount](
		r.MqlRuntime, r.cacheServiceAccountID, (*mqlClaudeOrganization).GetServiceAccounts)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.ServiceAccount.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return sa, nil
}

func (r *mqlClaudeOrganizationWorkspaceServiceAccountMember) workspace() (*mqlClaudeOrganizationWorkspace, error) {
	ws, ok, err := lookupWorkspace(r.MqlRuntime, r.cacheWorkspaceID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Workspace.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return ws, nil
}
