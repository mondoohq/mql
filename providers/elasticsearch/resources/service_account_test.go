// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: GET /_security/service with one built-in and one user-managed
// account, in the shape the API reference documents; no target showed this.
const serviceAccountsJSON = `{
	"elastic/fleet-server": {
		"type": "built_in",
		"role_descriptor": {
			"cluster": ["monitor", "manage_own_api_key"],
			"indices": [{"names": ["logs-*"], "privileges": ["write", "create_index"], "allow_restricted_indices": false}]
		}
	},
	"acme/ingest": {
		"type": "user_managed",
		"enabled": false,
		"roles": ["ingest_writer"],
		"description": "Ingest pipeline",
		"created_at": 1765400000000,
		"created_by": {"username": "admin", "realm": "native1", "realm_type": "native"},
		"updated_at": 1765500000000,
		"updated_by": {"username": "ops", "realm": "native1", "realm_type": "native"}
	}
}`

func TestServiceAccountArgsBuiltIn(t *testing.T) {
	var resp map[string]esServiceAccount
	require.NoError(t, json.Unmarshal([]byte(serviceAccountsJSON), &resp))

	args := serviceAccountArgs("es", "elastic/fleet-server", resp["elastic/fleet-server"])
	assert.Equal(t, "es/serviceaccount/elastic/fleet-server", args["__id"].Value)
	assert.Equal(t, "elastic", args["namespace"].Value)
	assert.Equal(t, "fleet-server", args["service"].Value)
	assert.Equal(t, "built_in", args["type"].Value)
	assert.Nil(t, args["enabled"].Value)
	assert.Equal(t, []any{}, args["roles"].Value)
	assert.Nil(t, args["description"].Value)
	assert.Nil(t, args["createdAt"].Value)
	assert.Nil(t, args["createdBy"].Value)
	assert.Equal(t, []any{"monitor", "manage_own_api_key"}, args["clusterPrivileges"].Value)
	require.NotNil(t, resp["elastic/fleet-server"].RoleDescriptor)
	assert.Equal(t, []string{"logs-*"}, resp["elastic/fleet-server"].RoleDescriptor.Indices[0].Names)
}

func TestServiceAccountArgsUserManaged(t *testing.T) {
	var resp map[string]esServiceAccount
	require.NoError(t, json.Unmarshal([]byte(serviceAccountsJSON), &resp))

	args := serviceAccountArgs("es", "acme/ingest", resp["acme/ingest"])
	assert.Equal(t, "user_managed", args["type"].Value)
	assert.Equal(t, false, args["enabled"].Value)
	assert.Equal(t, []any{"ingest_writer"}, args["roles"].Value)
	assert.Equal(t, "Ingest pipeline", args["description"].Value)
	assert.Equal(t, time.UnixMilli(1765400000000).UTC(), *args["createdAt"].Value.(*time.Time))
	assert.Equal(t, "admin", args["createdBy"].Value)
	assert.Equal(t, time.UnixMilli(1765500000000).UTC(), *args["updatedAt"].Value.(*time.Time))
	assert.Equal(t, "ops", args["updatedBy"].Value)
	assert.Equal(t, []any{}, args["clusterPrivileges"].Value)
}

func TestServiceAccountArgsLegacyNoType(t *testing.T) {
	// Synthetic: a cluster that predates user-managed accounts omits type; no target showed this.
	var acct esServiceAccount
	require.NoError(t, json.Unmarshal([]byte(`{"role_descriptor": {"cluster": ["monitor"]}}`), &acct))
	args := serviceAccountArgs("es", "elastic/kibana", acct)
	assert.Equal(t, "built_in", args["type"].Value)

	// Synthetic: no type and no role descriptor; type stays null.
	args = serviceAccountArgs("es", "x/y", esServiceAccount{})
	assert.Nil(t, args["type"].Value)
}

func TestServiceCredentialTokenNames(t *testing.T) {
	// Synthetic: GET /_security/service/elastic/fleet-server/credential with
	// two index tokens and one file token; no target showed this.
	var c esServiceCredentials
	require.NoError(t, json.Unmarshal([]byte(`{
		"service_account": "elastic/fleet-server",
		"count": 3,
		"tokens": {"token2": {}, "token1": {}},
		"nodes_credentials": {
			"_nodes": {"total": 2, "successful": 2, "failed": 0},
			"file_tokens": {"file-token": {"nodes": ["node0", "node1"]}}
		}
	}`), &c))
	assert.Equal(t, int64(3), c.Count)
	assert.Equal(t, []any{"token1", "token2"}, indexTokenNames(&c))
	assert.Equal(t, []any{"file-token"}, fileTokenNames(&c))

	// Synthetic: an account with no tokens; both lists empty.
	var none esServiceCredentials
	require.NoError(t, json.Unmarshal([]byte(`{"count": 0, "tokens": {}, "nodes_credentials": {"file_tokens": {}}}`), &none))
	assert.Equal(t, []any{}, indexTokenNames(&none))
	assert.Equal(t, []any{}, fileTokenNames(&none))
}
