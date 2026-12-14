// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/mistral/internal/mistralai"
)

func fetchByScope(results map[string]any) func(string) ([]mistralai.ConnectorCredential, error) {
	return func(scope string) ([]mistralai.ConnectorCredential, error) {
		switch v := results[scope].(type) {
		case error:
			return nil, v
		case []mistralai.ConnectorCredential:
			return v, nil
		}
		return nil, nil
	}
}

var bothScopes = []string{mistralai.CredentialScopeOrganization, mistralai.CredentialScopeWorkspace}

// Synthetic: a workspace key that may read workspace credentials but not organization ones; no live account was checked.
func TestGatherCredentials_SkipsARefusedScope(t *testing.T) {
	got, err := gatherCredentials(bothScopes, fetchByScope(map[string]any{
		"organization": &mistralai.APIError{StatusCode: 403},
		"workspace":    []mistralai.ConnectorCredential{{Name: "ws", Scope: "workspace"}},
	}))
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "ws", got[0].Name)
	assert.Equal(t, "workspace", got[0].scope)
}

// Synthetic: both scopes refused.
func TestGatherCredentials_AllScopesRefused(t *testing.T) {
	denied := &mistralai.APIError{StatusCode: 403}
	got, err := gatherCredentials(bothScopes, fetchByScope(map[string]any{
		"organization": denied,
		"workspace":    &mistralai.APIError{StatusCode: 401},
	}))
	assert.Nil(t, got)
	assert.True(t, mistralai.IsAccessDenied(err))
}

// Synthetic: a server error on one scope fails the read rather than hiding credentials.
func TestGatherCredentials_OtherErrorsFail(t *testing.T) {
	boom := errors.New("request failed: connection reset")
	_, err := gatherCredentials(bothScopes, fetchByScope(map[string]any{
		"organization": []mistralai.ConnectorCredential{{Name: "org"}},
		"workspace":    boom,
	}))
	assert.Same(t, boom, err)
}

// Synthetic: no credentials at either scope.
func TestGatherCredentials_NoneConfigured(t *testing.T) {
	got, err := gatherCredentials(bothScopes, fetchByScope(map[string]any{}))
	require.NoError(t, err)
	assert.Empty(t, got)
}

// Synthetic: one checked and one never-checked credential.
func TestCredentialArgs(t *testing.T) {
	checked := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	msg := "oauth expired"
	args := credentialArgs("conn-1", scopedCredential{scope: "workspace", ConnectorCredential: mistralai.ConnectorCredential{
		Name: "default", AuthenticationType: "oauth2", Scope: "workspace",
		Status: &mistralai.CredentialStatus{StatusType: "invalid", LastCheckedAt: &checked, ErrorMessage: &msg},
	}})
	assert.Equal(t, "conn-1/workspace/credentials/default", args["__id"].Value)
	assert.Equal(t, "invalid", args["status"].Value)
	assert.Equal(t, &checked, args["statusCheckedAt"].Value)
	assert.Equal(t, "oauth expired", args["statusError"].Value)

	never := credentialArgs("conn-1", scopedCredential{scope: "organization", ConnectorCredential: mistralai.ConnectorCredential{Name: "default"}})
	assert.Equal(t, llx.NilData, never["status"])
	assert.Equal(t, llx.NilData, never["statusCheckedAt"])
	assert.Equal(t, llx.NilData, never["statusError"])
	assert.NotEqual(t, args["__id"].Value, never["__id"].Value, "one name at two scopes must not share an id")
}

// Synthetic: tools with and without their own id.
func TestConnectorToolID(t *testing.T) {
	assert.Equal(t, "tool-1", connectorToolID("conn-1", mistralai.ConnectorTool{ID: "tool-1", Name: "x"}))
	assert.Equal(t, "conn-1/tools/search", connectorToolID("conn-1", mistralai.ConnectorTool{Name: "search"}))
	assert.NotEqual(t,
		connectorToolID("conn-1", mistralai.ConnectorTool{Name: "search"}),
		connectorToolID("conn-2", mistralai.ConnectorTool{Name: "search"}))
}
