// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	cs "github.com/codesphere-cloud/cs-go/api/openapi_client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: workspaces shaped per the API schema, decoded by the vendor
// client; no live Codesphere account was available.
func TestWorkspaceArgs(t *testing.T) {
	var w cs.WorkspacesGetWorkspace200Response
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": 101, "teamId": 12, "name": "api", "planId": 8, "isPrivateRepo": true,
		"replicas": 2, "dataCenterId": 2, "userId": 42,
		"gitUrl": "https://ghp_secret@github.com/acme/api.git", "initialBranch": "main",
		"sourceWorkspaceId": 99, "welcomeMessage": null, "vpnConfig": "office",
		"restricted": true, "collectTraces": false, "persistentLogs": true,
		"devDomain": "101-3000.dev.example.com", "baseImage": "ubuntu-24.04",
		"createdAt": "2026-02-03T04:05:06Z"
	}`), &w))
	args := workspaceArgs(&w)
	assert.Equal(t, int64(101), args["id"].Value)
	assert.Equal(t, "https://xxxxx@github.com/acme/api.git", args["gitUrl"].Value)
	assert.Equal(t, true, args["isPrivateRepo"].Value)
	assert.Equal(t, true, args["restricted"].Value)
	assert.Equal(t, false, args["collectTraces"].Value)
	assert.Equal(t, true, args["persistentLogs"].Value)
	assert.Equal(t, true, args["hasVpnConfig"].Value)
	assert.Nil(t, args["welcomeMessage"].Value)
	assert.Equal(t, "101-3000.dev.example.com", args["devDomain"].Value)

	var bare cs.WorkspacesGetWorkspace200Response
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": 102, "teamId": 12, "name": "scratch", "planId": 8, "isPrivateRepo": false,
		"replicas": 1, "dataCenterId": 2, "userId": 42,
		"gitUrl": null, "initialBranch": null, "sourceWorkspaceId": null,
		"welcomeMessage": null, "vpnConfig": null,
		"restricted": false, "collectTraces": false, "persistentLogs": false,
		"createdAt": "2026-02-03T04:05:06Z"
	}`), &bare))
	args = workspaceArgs(&bare)
	assert.Nil(t, args["gitUrl"].Value, "no repository is null, not an empty string")
	assert.Nil(t, args["initialBranch"].Value)
	assert.Nil(t, args["devDomain"].Value)
	assert.Equal(t, false, args["hasVpnConfig"].Value)
}

// Synthetic: environment variables shaped per the API schema; the values
// must never reach the result.
func TestEnvVarNames(t *testing.T) {
	var vars []cs.WorkspacesCreateWorkspaceRequestEnvInner
	require.NoError(t, json.Unmarshal([]byte(`[
		{"name": "DATABASE_URL", "value": "postgres://app:hunter2@db/app"},
		{"name": "LOG_LEVEL", "value": "debug"}
	]`), &vars))
	names := envVarNames(vars)
	assert.Equal(t, []any{"DATABASE_URL", "LOG_LEVEL"}, names)
	for _, n := range names {
		assert.NotContains(t, n, "hunter2")
	}
	assert.Empty(t, envVarNames(nil))
}

// Synthetic: pipeline status entries shaped per the API schema.
func TestPipelineStageArgs(t *testing.T) {
	var list []cs.WorkspacesPipelineStatus200ResponseInner
	require.NoError(t, json.Unmarshal([]byte(`[
		{"state": "success", "startedAt": "2026-02-03T04:05:06Z", "finishedAt": "2026-02-03T04:06:00Z",
		 "steps": [{"state": "success"}], "replica": "0", "server": "codesphere-ide"},
		{"state": "running", "startedAt": "2026-02-03T04:07:00Z",
		 "steps": [], "replica": "1", "server": "web"}
	]`), &list))
	done := pipelineStageArgs(101, "prepare", &list[0])
	assert.Equal(t, "101\x00prepare\x00codesphere-ide\x000", done["__id"].Value)
	assert.Equal(t, "prepare", done["stage"].Value)
	assert.Equal(t, "success", done["state"].Value)
	assert.NotNil(t, done["finishedAt"].Value)

	running := pipelineStageArgs(101, "run", &list[1])
	assert.Equal(t, "101\x00run\x00web\x001", running["__id"].Value)
	assert.Equal(t, "web", running["server"].Value)
	assert.Nil(t, running["finishedAt"].Value, "a stage still running has no finish time")
	assert.NotEqual(t, done["__id"].Value, running["__id"].Value)
}
