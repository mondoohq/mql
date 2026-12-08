// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ces "google.golang.org/api/ces/v1"
	"google.golang.org/api/googleapi"
)

func TestCesEndpoint(t *testing.T) {
	// Synthetic: us and eu have regional endpoints in the v1 discovery
	// document; anything else goes to the global endpoint.
	for loc, want := range map[string]string{
		"us":          "https://ces.us.rep.googleapis.com/",
		"eu":          "https://ces.eu.rep.googleapis.com/",
		"global":      "https://ces.googleapis.com/",
		"us-central1": "https://ces.googleapis.com/",
	} {
		got, err := cesEndpoint(loc)
		require.NoError(t, err, loc)
		assert.Equal(t, want, got)
	}
}

func TestCesEndpointRejectsMalformedLocations(t *testing.T) {
	// Synthetic: the location comes from API data and ends up in request
	// paths, so anything not shaped like a location ID is refused.
	for _, loc := range []string{"evil.com/x", "", "US", "us/../x", "eu.evil.com"} {
		_, err := cesEndpoint(loc)
		assert.Error(t, err, loc)
	}
}

func TestCesInProject(t *testing.T) {
	// Synthetic: references are followed only into the scanned project.
	assert.True(t, cesInProject(nil, "projects/p/locations/global/inspectTemplates/t", "p"))
	assert.False(t, cesInProject(nil, "projects/other/locations/global/inspectTemplates/t", "p"))
	assert.False(t, cesInProject(nil, "inspectTemplates/t", "p"))
	assert.False(t, cesProjectIsScanned(nil, "123", "p"))
	assert.True(t, cesServiceAccountInProject("tools@p.iam.gserviceaccount.com", "p"))
	assert.False(t, cesServiceAccountInProject("tools@other.iam.gserviceaccount.com", "p"))
	assert.False(t, cesServiceAccountInProject("tools@p.iam.gserviceaccount.com.evil.com", "p"))
	assert.False(t, cesServiceAccountInProject("", "p"))
}

func TestCesAuthOf(t *testing.T) {
	// Synthetic: one case per authentication kind.
	assert.Equal(t, cesAuth{}, cesAuthOf(nil))
	assert.Equal(t, cesAuth{authType: "SERVICE_ACCOUNT", serviceAccount: "tools@p.iam.gserviceaccount.com"},
		cesAuthOf(&ces.ApiAuthentication{ServiceAccountAuthConfig: &ces.ServiceAccountAuthConfig{ServiceAccount: "tools@p.iam.gserviceaccount.com"}}))
	assert.Equal(t, cesAuth{authType: "SERVICE_AGENT_ID_TOKEN"},
		cesAuthOf(&ces.ApiAuthentication{ServiceAgentIdTokenAuthConfig: &ces.ServiceAgentIdTokenAuthConfig{}}))
	assert.Equal(t, cesAuth{authType: "API_KEY", secretVersion: "projects/p/secrets/k/versions/3"},
		cesAuthOf(&ces.ApiAuthentication{ApiKeyConfig: &ces.ApiKeyConfig{ApiKeySecretVersion: "projects/p/secrets/k/versions/3"}}))
	assert.Equal(t, cesAuth{authType: "OAUTH", secretVersion: "projects/p/secrets/c/versions/1", oauthEndpoint: "https://idp.example.com/token", oauthGrantType: "CLIENT_CREDENTIAL"},
		cesAuthOf(&ces.ApiAuthentication{OauthConfig: &ces.OAuthConfig{ClientSecretVersion: "projects/p/secrets/c/versions/1", TokenEndpoint: "https://idp.example.com/token", OauthGrantType: "CLIENT_CREDENTIAL"}}))
	assert.Equal(t, cesAuth{authType: "BEARER_TOKEN"},
		cesAuthOf(&ces.ApiAuthentication{BearerTokenConfig: &ces.BearerTokenConfig{Token: "$context.variables.token"}}))
}

func TestCesToolDetailsDecode(t *testing.T) {
	// Synthetic: an OpenAPI tool shaped after the v1 discovery document.
	body := `{
		"name": "projects/p/locations/us/apps/a/tools/t1",
		"openApiTool": {
			"url": "https://api.example.com",
			"apiAuthentication": {"apiKeyConfig": {"apiKeySecretVersion": "projects/p/secrets/k/versions/2", "keyName": "x-api-key", "requestLocation": "HEADER"}},
			"serviceDirectoryConfig": {"service": "projects/p/locations/us-central1/namespaces/n/services/s"},
			"tlsConfig": {"caCerts": [{"displayName": "ca", "cert": "AAAA"}]}
		},
		"timeout": "30s"
	}`
	var tool ces.Tool
	require.NoError(t, json.Unmarshal([]byte(body), &tool))
	d := cesToolDetailsOf(&tool)
	assert.Equal(t, "OPEN_API", d.toolType)
	assert.Equal(t, "https://api.example.com", d.endpoint)
	assert.Equal(t, "API_KEY", d.auth.authType)
	assert.Equal(t, "2", parseSecretVersionName(d.auth.secretVersion).version)
	assert.Equal(t, "projects/p/locations/us-central1/namespaces/n/services/s", d.serviceDirectory)
	assert.Equal(t, int64(1), d.caCertCount)
	got := cesDurationSeconds(tool.Timeout)
	require.NotNil(t, got)
	assert.Equal(t, int64(30), *got)

	assert.Equal(t, "MCP", cesToolDetailsOf(&ces.Tool{McpTool: &ces.McpTool{ServerAddress: "https://mcp.example.com/"}}).toolType)
	assert.Equal(t, "projects/p/locations/us/connections/c",
		cesToolDetailsOf(&ces.Tool{ConnectorTool: &ces.ConnectorTool{Connection: "projects/p/locations/us/connections/c"}}).connection)
	assert.Equal(t, "", cesToolDetailsOf(&ces.Tool{}).toolType)
}

func TestCesToolsetDetails(t *testing.T) {
	// Synthetic: an MCP toolset authenticating as a service account.
	d := cesToolsetDetailsOf(&ces.Toolset{McpToolset: &ces.McpToolset{
		ServerAddress:     "https://mcp.example.com/",
		ApiAuthentication: &ces.ApiAuthentication{ServiceAccountAuthConfig: &ces.ServiceAccountAuthConfig{ServiceAccount: "sa@p.iam.gserviceaccount.com"}},
	}})
	assert.Equal(t, "MCP", d.toolType)
	assert.Equal(t, "https://mcp.example.com/", d.endpoint)
	assert.Equal(t, "sa@p.iam.gserviceaccount.com", d.auth.serviceAccount)
	assert.Equal(t, "", cesToolsetDetailsOf(&ces.Toolset{}).toolType)
}

func TestCesAgentDecode(t *testing.T) {
	// Synthetic: a remote A2A agent with two enabled callbacks and one disabled.
	body := `{
		"name": "projects/p/locations/us/apps/a/agents/g1",
		"remoteA2aAgent": {"a2aConfig": {"agentRegistry": "projects/p/locations/us-central1/agents/r1", "apiAuthentication": {"serviceAgentIdTokenAuthConfig": {}}}},
		"beforeModelCallbacks": [{"pythonCode": "def f(): pass"}, {"pythonCode": "def g(): pass", "disabled": true}],
		"afterToolCallbacks": [{"pythonCode": "def h(): pass"}]
	}`
	var a ces.Agent
	require.NoError(t, json.Unmarshal([]byte(body), &a))
	assert.Equal(t, "REMOTE_A2A_AGENT", cesAgentType(&a))
	assert.Equal(t, int64(2), cesEnabledCallbacks(&a))
	assert.Equal(t, "SERVICE_AGENT_ID_TOKEN", cesAuthOf(a.RemoteA2aAgent.A2aConfig.ApiAuthentication).authType)

	assert.Equal(t, "LLM_AGENT", cesAgentType(&ces.Agent{}))
	assert.Equal(t, "REMOTE_DIALOGFLOW_AGENT", cesAgentType(&ces.Agent{RemoteDialogflowAgent: &ces.AgentRemoteDialogflowAgent{}}))
	assert.Equal(t, int64(0), cesEnabledCallbacks(&ces.Agent{}))
}

func TestCesGuardrailDecode(t *testing.T) {
	// Synthetic: prompt security falls open when either its own flag or its
	// custom policy says so; kinds without the setting report null.
	open := cesGuardrailFailOpen(&ces.Guardrail{LlmPromptSecurity: &ces.GuardrailLlmPromptSecurity{CustomPolicy: &ces.GuardrailLlmPolicy{FailOpen: true}}})
	require.NotNil(t, open)
	assert.True(t, *open)
	closed := cesGuardrailFailOpen(&ces.Guardrail{LlmPolicy: &ces.GuardrailLlmPolicy{}})
	require.NotNil(t, closed)
	assert.False(t, *closed)
	assert.Nil(t, cesGuardrailFailOpen(&ces.Guardrail{ContentFilter: &ces.GuardrailContentFilter{}}))

	assert.Equal(t, "MODEL_SAFETY", cesGuardrailType(&ces.Guardrail{ModelSafety: &ces.GuardrailModelSafety{}}))
	assert.Equal(t, "SUPERVISOR", cesGuardrailType(&ces.Guardrail{Supervisor: &ces.GuardrailSupervisor{}}))
	assert.Equal(t, "", cesGuardrailType(&ces.Guardrail{}))

	assert.Equal(t, map[string]any{"HARM_CATEGORY_HATE_SPEECH": "BLOCK_LOW_AND_ABOVE"},
		cesSafetySettings(&ces.GuardrailModelSafety{SafetySettings: []*ces.GuardrailModelSafetySafetySetting{
			{Category: "HARM_CATEGORY_HATE_SPEECH", Threshold: "BLOCK_LOW_AND_ABOVE"}, nil,
		}}))
	assert.Equal(t, map[string]any{}, cesSafetySettings(nil))

	assert.Equal(t, "TRANSFER_AGENT", cesTriggerActionType(&ces.TriggerAction{TransferAgent: &ces.TriggerActionTransferAgent{}}))
	assert.Equal(t, "", cesTriggerActionType(nil))
}

func TestCesGcsUri(t *testing.T) {
	// Synthetic: the bucket is given by name or as a URI, with or without a prefix.
	assert.Equal(t, "gs://rec/calls/2026", cesGcsUri(&ces.AudioRecordingConfig{GcsBucket: "rec", GcsPathPrefix: "/calls/2026/"}))
	assert.Equal(t, "gs://rec", cesGcsUri(&ces.AudioRecordingConfig{GcsBucket: "gs://rec"}))
	assert.Equal(t, "", cesGcsUri(&ces.AudioRecordingConfig{GcsPathPrefix: "x"}))
	assert.Equal(t, "", cesGcsUri(nil))
}

func TestCesCanonicalName(t *testing.T) {
	// Synthetic: a name carrying the project number matches the same name
	// carrying the ID; another project's number does not.
	number := func() string { return "123" }
	assert.True(t, cesSameName("projects/123/locations/us/apps/a/agents/g", "projects/p/locations/us/apps/a/agents/g", "p", number))
	assert.False(t, cesSameName("projects/456/locations/us/apps/a/agents/g", "projects/p/locations/us/apps/a/agents/g", "p", number))
	assert.False(t, cesSameName("projects/p/locations/us/apps/a/agents/g", "projects/p/locations/us/apps/a/agents/h", "p", number))
}

func TestCesLocationResult(t *testing.T) {
	// Synthetic: a location the API does not serve answers 400 and holds
	// nothing; a refusal and any other error pass through.
	items, err := cesLocationResult([]any{"x"}, &googleapi.Error{Code: 400})
	assert.NoError(t, err)
	assert.Nil(t, items)

	denied := &googleapi.Error{Code: 403, Message: "Permission 'ces.apps.list' denied"}
	_, err = cesLocationResult(nil, denied)
	assert.ErrorIs(t, err, denied)

	boom := errors.New("connection reset")
	_, err = cesLocationResult(nil, boom)
	assert.ErrorIs(t, err, boom)
}

func TestCesAppSettingsDecode(t *testing.T) {
	// Synthetic: app-level settings shaped after the v1 discovery document;
	// no target showed this.
	body := `{
		"name": "projects/p/locations/us/apps/a1",
		"pinned": true,
		"metadata": {"team": "support"},
		"errorHandlingSettings": {"errorHandlingStrategy": "END_SESSION"},
		"defaultChannelProfile": {"channelType": "WEB_UI"},
		"dataStoreSettings": {"engines": [
			{"name": "projects/p/locations/us/collections/default_collection/engines/e1", "type": "ENGINE_TYPE_SEARCH"},
			{"name": ""}
		]}
	}`
	var a ces.App
	require.NoError(t, json.Unmarshal([]byte(body), &a))
	assert.True(t, a.Pinned)
	assert.Equal(t, map[string]any{"team": "support"}, cesMetadata(a.Metadata))
	assert.Equal(t, "END_SESSION", cesErrorHandlingStrategy(a.ErrorHandlingSettings))
	assert.Equal(t, "WEB_UI", cesChannelType(a.DefaultChannelProfile))
	assert.Equal(t, []string{"projects/p/locations/us/collections/default_collection/engines/e1"}, cesDataStoreEngines(a.DataStoreSettings))
}

func TestCesAppSettingsAbsent(t *testing.T) {
	// Synthetic: an app with none of the optional settings.
	assert.Equal(t, map[string]any{}, cesMetadata(nil))
	assert.Empty(t, cesErrorHandlingStrategy(nil))
	assert.Empty(t, cesChannelType(nil))
	assert.Nil(t, cesDataStoreEngines(nil))
}
