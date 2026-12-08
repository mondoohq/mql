// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGroupArgs(t *testing.T) {
	// Synthetic: a SCIM-provisioned group tied to a connection; no target showed this.
	var g management.Group
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "grp_1",
		"name": "engineering",
		"external_id": "scim-42",
		"connection_id": "con_1",
		"tenant_name": "example",
		"created_at": "2026-11-01T10:00:00.000Z",
		"updated_at": "2026-11-02T11:00:00.000Z"
	}`), &g))
	args, connectionID := groupArgs(&g)
	assert.Equal(t, "grp_1", args["id"].Value)
	assert.Equal(t, "engineering", args["name"].Value)
	assert.Equal(t, "scim-42", args["externalId"].Value)
	assert.Equal(t, "example", args["tenantName"].Value)
	created := args["createdAt"].Value.(*time.Time)
	assert.True(t, created.Equal(time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)))
	updated := args["updatedAt"].Value.(*time.Time)
	assert.True(t, updated.Equal(time.Date(2026, 11, 2, 11, 0, 0, 0, time.UTC)))
	require.NotNil(t, connectionID)
	assert.Equal(t, "con_1", *connectionID)

	// Synthetic: a tenant group with no connection, external ID, or timestamps; all null.
	var tenantGroup management.Group
	require.NoError(t, json.Unmarshal([]byte(`{"id": "grp_2", "name": "admins"}`), &tenantGroup))
	args, connectionID = groupArgs(&tenantGroup)
	assert.Nil(t, connectionID)
	assert.Nil(t, args["externalId"].Value)
	assert.Nil(t, args["tenantName"].Value)
	assert.Nil(t, args["createdAt"].Value)
	assert.Nil(t, args["updatedAt"].Value)

	// Synthetic: an empty connection_id is treated as no connection.
	var empty management.Group
	require.NoError(t, json.Unmarshal([]byte(`{"id": "grp_3", "connection_id": ""}`), &empty))
	_, connectionID = groupArgs(&empty)
	assert.Nil(t, connectionID)
}
